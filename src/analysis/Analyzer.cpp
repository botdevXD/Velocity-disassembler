#include "analysis/Analyzer.h"
#include "disasm/Shapes.h"
#include "analysis/Prologue.h"
#include "analysis/Signature.h"
#include "analysis/Abi.h"
#include "analysis/Constants.h"
#include "analysis/DataRefs.h"
#include "analysis/Runtime.h"
#include "core/Log.h"
#include "disasm/Disassembler.h"
#include "pe/PEFormat.h"

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <cstring>
#include <functional>
#include <map>
#include <mutex>

namespace velocity_dism::analysis {

using disasm::Disassembler;
using disasm::FlowKind;
using disasm::Instruction;

static constexpr size_t kRuntimeFunctionSize = 12;

void Analyzer::collectPdataSeeds(std::vector<VA>& seeds,
                                 Marks& seen) const {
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
        if (seen.add(va)) seeds.push_back(va);
    }
    std::sort(ranges_.begin(), ranges_.end(), [](const Range& a, const Range& b) { return a.begin < b.begin; });
    VELOCITY_DISM_DBG("pdata seeded %zu function starts", count);
}

void Analyzer::unixRanges() const {
    const Image& img = *prog_.image();
    if (!img.isUnix()) return;
    for (const auto& [from, to] : img.functionRanges()) ranges_.push_back({from, to, from});
    const auto& starts = img.functionStarts();
    for (size_t i = 0; i < starts.size() && img.functionRanges().empty(); ++i) {
        const Section* s = img.sectionForVA(img.rvaToVA(starts[i]));
        if (!s || !s->executable) continue;
        u32 end = static_cast<u32>(s->rva + s->virtualSize);
        if (i + 1 < starts.size()) end = std::min(end, starts[i + 1]);
        ranges_.push_back({starts[i], end, starts[i]});
    }
    for (const auto& [fn, pad] : img.landingPads()) extra_[img.rvaToVA(fn)].push_back(img.rvaToVA(pad));
}

void Analyzer::guardRanges() {
    const Image& img = *prog_.image();
    const auto& all = prog_.guards();
    if (!img.is64()) anchored_ = all;
    for (u32 i = 0; i < all.size(); ++i) {
        if (all[i].anchor) { anchors_.emplace(all[i].anchor, i); continue; }
        auto& more = extra_[img.rvaToVA(all[i].fn)];
        for (const Guard& g : all[i].tries) {
            if (!g.funclet) more.push_back(img.rvaToVA(g.handler));
            for (const u32 r : g.resume) {
                const u32 in = ownerOf(r);
                if (in && in != all[i].fn) extra_[img.rvaToVA(in)].push_back(img.rvaToVA(r));
                else more.push_back(img.rvaToVA(r));
            }
        }
    }
}

void Analyzer::settleGuards() {
    const Image& img = *prog_.image();
    if (anchors_.empty()) return;
    std::vector<Guarded> all = anchored_;
    for (Guarded& g : all) {
        if (!g.anchor) continue;
        const Function* fn = prog_.functionContaining(img.rvaToVA(g.anchor));
        g.fn = fn && img.rvaToVA(g.anchor) - fn->entry < 0x40 ? static_cast<u32>(img.vaToRVA(fn->entry)) : 0;
    }
    std::erase_if(all, [](const Guarded& g) { return !g.fn; });
    prog_.setGuards(std::move(all));
}

Analyzer::Seeds Analyzer::startSeeds() const {
    Image* img = prog_.image();
    Seeds s;
    s.seen.reset(img->imageBase(), reach_);
    const auto add = [&](VA v) { if (v && img->isExecutableVA(v) && s.seen.add(v)) s.list.push_back(v); };
    add(img->entryPoint());
    for (const auto& e : img->exports())
        if (!e.isForwarder && e.va) add(e.va);
    for (const u32 r : img->functionStarts()) add(img->rvaToVA(r));
    collectPdataSeeds(s.list, s.seen);
    unixRanges();
    return s;
}

std::vector<VA> Analyzer::collectSeeds(Seeds seeds, const std::vector<u32>& callees) const {
    Image* img = prog_.image();
    const auto add = [&](VA v) { if (v && img->isExecutableVA(v) && seeds.seen.add(v)) seeds.list.push_back(v); };
    for (const u32 r : callees) {
        u32 to;
        std::memcpy(&to, img->imageData() + r, 4);
        if (to && !ownerOf(to)) add(img->rvaToVA(to));
    }
    for (const auto& t : img->rvaTables())
        for (u32 r = t.rva; t.functions && r < t.end(); r += t.stride) {
            u32 f;
            std::memcpy(&f, img->imageData() + r, 4);
            if (f && !ownerOf(f)) add(img->rvaToVA(f));
        }
    return std::move(seeds.list);
}

struct ArgFx { u16 rd = 0, wr = 0; };

static int slowNumberOf(ZydisRegister r) {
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

struct Registers {
    static constexpr size_t kCount = ZYDIS_REGISTER_MAX_VALUE + 1;
    i8 number[kCount], wide[kCount], narrow[kCount];
    Registers() {
        for (size_t i = 0; i < kCount; ++i) {
            const auto r = static_cast<ZydisRegister>(i);
            const auto c = ZydisRegisterGetClass(r);
            number[i] = static_cast<i8>(slowNumberOf(r));
            wide[i] = c == ZYDIS_REGCLASS_GPR64 || (c == ZYDIS_REGCLASS_GPR32 && ZydisRegisterGetId(r) == 0) ? ZydisRegisterGetId(r) : -1;
            narrow[i] = c == ZYDIS_REGCLASS_GPR32 ? ZydisRegisterGetId(r) : -1;
        }
    }
};
static const Registers kRegisters;

static int numberOf(ZydisRegister r) { return kRegisters.number[r]; }

struct ArgBits {
    u16 bit[Registers::kCount];
    explicit ArgBits(const Abi& abi) { for (size_t i = 0; i < Registers::kCount; ++i) bit[i] = abi.bit(kRegisters.number[i]) | abi.extra(kRegisters.number[i]); }
};

template <class D, class O>
static bool zeroes(const D& d, const O* ops) {
    switch (d.mnemonic) {
        case ZYDIS_MNEMONIC_XOR: case ZYDIS_MNEMONIC_SUB: case ZYDIS_MNEMONIC_SBB: case ZYDIS_MNEMONIC_XORPS:
        case ZYDIS_MNEMONIC_XORPD: case ZYDIS_MNEMONIC_PXOR: case ZYDIS_MNEMONIC_PCMPEQD:
        case ZYDIS_MNEMONIC_PCMPEQB: case ZYDIS_MNEMONIC_PCMPEQW:
            return ops[0].type == ZYDIS_OPERAND_TYPE_REGISTER && ops[1].type == ZYDIS_OPERAND_TYPE_REGISTER &&
                   ops[0].reg.value == ops[1].reg.value;
        case ZYDIS_MNEMONIC_VXORPS: case ZYDIS_MNEMONIC_VXORPD: case ZYDIS_MNEMONIC_VPXOR: case ZYDIS_MNEMONIC_VPXORD: case ZYDIS_MNEMONIC_VPXORQ:
        case ZYDIS_MNEMONIC_VPCMPEQB: case ZYDIS_MNEMONIC_VPCMPEQW: case ZYDIS_MNEMONIC_VPCMPEQD:
            return d.operand_count_visible == 3 && ops[1].type == ZYDIS_OPERAND_TYPE_REGISTER && ops[2].type == ZYDIS_OPERAND_TYPE_REGISTER && ops[1].reg.value == ops[2].reg.value;
        case ZYDIS_MNEMONIC_OR: return ops[0].type == ZYDIS_OPERAND_TYPE_REGISTER && ops[1].type == ZYDIS_OPERAND_TYPE_IMMEDIATE && ops[1].imm.value.s == -1;
        case ZYDIS_MNEMONIC_AND: return ops[0].type == ZYDIS_OPERAND_TYPE_REGISTER && ops[1].type == ZYDIS_OPERAND_TYPE_IMMEDIATE && !ops[1].imm.value.s;
        default: return false;
    }
}

template <class D>
static bool partial(const D& d) {
    switch (d.mnemonic) {
        case ZYDIS_MNEMONIC_SQRTSS: case ZYDIS_MNEMONIC_SQRTSD: case ZYDIS_MNEMONIC_ROUNDSS: case ZYDIS_MNEMONIC_ROUNDSD:
        case ZYDIS_MNEMONIC_RCPSS: case ZYDIS_MNEMONIC_RSQRTSS: case ZYDIS_MNEMONIC_MOVSS: case ZYDIS_MNEMONIC_MOVSD:
        case ZYDIS_MNEMONIC_MOVLPS: case ZYDIS_MNEMONIC_MOVLPD: case ZYDIS_MNEMONIC_MOVHLPS: return true;
        default: return d.meta.category == ZYDIS_CATEGORY_CONVERT;
    }
}

struct Effects {
    ArgFx fx;
    u32   written = 0, read = 0;
    bool  raxRead = false, stores = false;
};

template <class D, class O>
static Effects effectsOf(const ArgBits& args, const D& d, const O* ops) {
    Effects e;
    const bool zero = zeroes(d, ops), part = partial(d), maybe = d.mnemonic >= ZYDIS_MNEMONIC_CMOVB && d.mnemonic <= ZYDIS_MNEMONIC_CMOVZ;
    for (int i = 0; i < d.operand_count; ++i) {
        const O& op = ops[i];
        if (op.type == ZYDIS_OPERAND_TYPE_REGISTER) {
            const u16 b = args.bit[op.reg.value];
            const int n = numberOf(op.reg.value);
            if ((op.actions & ZYDIS_OPERAND_ACTION_MASK_READ) || (maybe && i == 0)) {
                if (n >= 0 && !zero && !(part && n >= 16)) e.read |= 1u << n;
                if (!zero && d.mnemonic != ZYDIS_MNEMONIC_CPUID && !(part && b >= 0x100 && (i == 0 || (i == 1 && d.operand_count_visible == 3 && d.encoding != ZYDIS_INSTRUCTION_ENCODING_LEGACY)))) e.fx.rd |= b;
                e.raxRead |= n == 0 && !(zero && d.mnemonic != ZYDIS_MNEMONIC_XOR && d.mnemonic != ZYDIS_MNEMONIC_SUB);
            }
            if (op.actions & ZYDIS_OPERAND_ACTION_MASK_WRITE) {
                e.fx.wr |= b;
                if (n >= 0) e.written |= 1u << n;
            }
        } else if (op.type == ZYDIS_OPERAND_TYPE_MEMORY) {
            const ZydisRegister base = op.mem.base, index = op.mem.index;
            e.fx.rd |= args.bit[base] | args.bit[index];
            for (const ZydisRegister r : {base, index}) if (const int n = numberOf(r); n >= 0) e.read |= 1u << n;
            e.raxRead |= numberOf(base) == 0 || numberOf(index) == 0;
            e.stores |= i < d.operand_count_visible && (op.actions & ZYDIS_OPERAND_ACTION_MASK_WRITE) && numberOf(base) != 4;
        }
    }
    return e;
}

static u16 namedArgs(const Image& img, const Abi& abi, const char* symbol) {
    const auto s = abi.sysv && symbol ? signatureOf(symbol, img.format()) : std::nullopt;
    if (!s) return 0;
    int ints = s->method, vecs = 0;
    for (const char k : s->kinds) { ints += k == 'i'; vecs += k == 'f'; }
    return static_cast<u16>(((1u << std::min(ints, abi.ints)) - 1) | ((1u << std::min(vecs, abi.vecs)) - 1) << 8);
}

class FrameTracker {
public:
    FrameTracker(bool x64, const Abi& abi) : x64_(x64), sysv_(abi.sysv), ptr_(x64 ? 8 : 4), first_(abi.firstStack) { off_[4] = 0; known_.set(4, true); }

    int args = 0;

    struct State { i32 off[3] = {}; u8 known = 0; bool set = false; };
    static constexpr int kKept[3] = {4, 5, 3};
    State state() const {
        State s{{}, 0, true};
        for (int i = 0; i < 3; ++i) if (known_[kKept[i]]) { s.off[i] = static_cast<i32>(off_[kKept[i]]); s.known |= 1 << i; }
        return s;
    }
    void begin(const State& s) {
        if (!x64_) return;
        known_.all = 0;
        known_.set(4, !s.set);
        off_[4] = low_;
        known_.set(5, !s.set && framed_);
        off_[5] = frame_;
        for (int i = 0; i < 3; ++i) if (s.known >> i & 1) { known_.set(kKept[i], true); off_[kKept[i]] = s.off[i]; }
    }

    int variadicFrom() const {
        if (sysv_) return testsAl_ && gpOffset_ >= 0 ? gpOffset_ / 8 : -1;
        return x64_ && spilled_ && va_ > 0 && va_ <= 3 ? va_ : -1;
    }

    static constexpr u16 kAlways = 0xFFFF;
    bool cares(u16 regs) const { return regs == kAlways || (known_.all | (sized_ ? 1 : 0)) & regs; }
    static u16 regsOf(const Lean& d, const LeanOperand* o, bool simple) {
        if (!simple) return kAlways;
        u16 regs = 0;
        const auto add = [&](ZydisRegister r) { if (const int n = kRegisters.wide[r]; n >= 0) regs |= static_cast<u16>(1u << n); };
        for (int i = 0; i < d.operand_count_visible; ++i) if (o[i].type == ZYDIS_OPERAND_TYPE_MEMORY && o[i].mem.index == ZYDIS_REGISTER_NONE) add(o[i].mem.base);
        if (d.meta.category == ZYDIS_CATEGORY_CALL) return regs | 0xF07;
        const int to = d.operand_count_visible > 0 && o[0].type == ZYDIS_OPERAND_TYPE_REGISTER ? kRegisters.wide[o[0].reg.value] : -1;
        switch (d.mnemonic) {
            case ZYDIS_MNEMONIC_PUSH: case ZYDIS_MNEMONIC_POP: case ZYDIS_MNEMONIC_LEAVE: return kAlways;
            case ZYDIS_MNEMONIC_CMP: case ZYDIS_MNEMONIC_TEST: return regs;
            default: break;
        }
        if (to == 4 || to == 5 || (!to && d.mnemonic == ZYDIS_MNEMONIC_MOV && o[1].type == ZYDIS_OPERAND_TYPE_IMMEDIATE)) return kAlways;
        if (to >= 0) add(o[0].reg.value);
        if (to >= 0 && d.mnemonic == ZYDIS_MNEMONIC_MOV && o[1].type == ZYDIS_OPERAND_TYPE_REGISTER) add(o[1].reg.value);
        return regs;
    }
    void insn(const Lean& d, const LeanOperand* o) {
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
        if (!settling_ && !x64_) return;
        if (x64_ && d.meta.category == ZYDIS_CATEGORY_CALL) {
            for (const int i : {0, 1, 2, 8, 9, 10, 11}) known_.set(i, false);
            if (sysv_) { known_.set(6, false); known_.set(7, false); }
            return;
        }
        const bool reg0 = d.operand_count_visible > 0 && o[0].type == ZYDIS_OPERAND_TYPE_REGISTER;
        const int  dst = reg0 ? id(o[0].reg.value) : -1;
        const bool imm1 = d.operand_count_visible > 1 && o[1].type == ZYDIS_OPERAND_TYPE_IMMEDIATE;
        switch (d.mnemonic) {
            case ZYDIS_MNEMONIC_PUSH: off_[4] -= ptr_; low_ = std::min(low_, off_[4]); return;
            case ZYDIS_MNEMONIC_POP:  off_[4] += ptr_; break;
            case ZYDIS_MNEMONIC_SUB:
                if (dst == 4 && imm1) { off_[4] -= o[1].imm.value.s; low_ = std::min(low_, off_[4]); return; }
                if (dst == 4 && o[1].type == ZYDIS_OPERAND_TYPE_REGISTER && id(o[1].reg.value) == 0) { probe(); return; }
                break;
            case ZYDIS_MNEMONIC_ADD: if (dst == 4 && imm1) { off_[4] += o[1].imm.value.s; return; } break;
            case ZYDIS_MNEMONIC_MOV:
                if (dst == 0 && imm1) { size_ = o[1].imm.value.s; sized_ = true; known_.set(0, false); return; }
                if (dst >= 0 && o[1].type == ZYDIS_OPERAND_TYPE_REGISTER) {
                    int s = id(o[1].reg.value);
                    if (s >= 0) { known_.set(dst, known_[s]); off_[dst] = off_[s]; keepFrame(dst); return; }
                }
                break;
            case ZYDIS_MNEMONIC_LEA:
                if (dst >= 0 && o[1].mem.index == ZYDIS_REGISTER_NONE) {
                    int s = id(o[1].mem.base);
                    if (s >= 0 && known_[s]) { known_.set(dst, true); off_[dst] = off_[s] + o[1].mem.disp.value; keepFrame(dst); return; }
                }
                break;
            case ZYDIS_MNEMONIC_LEAVE:
                if (x64_) { off_[4] = off_[5] + ptr_; known_.set(4, known_[5]); known_.set(5, false); }
                return;
            case ZYDIS_MNEMONIC_CMP: case ZYDIS_MNEMONIC_TEST: return;
            default: break;
        }
        if (dst >= 0 && (o[0].actions & ZYDIS_OPERAND_ACTION_MASK_WRITE)) { known_.set(dst, false); if (!dst) sized_ = false; }
    }
    void probe() {
        if (!sized_) { known_.set(4, false); return; }
        off_[4] -= size_;
        low_ = std::min(low_, off_[4]);
    }
    bool settling() const { return settling_; }
    bool level() const { return known_[4] && !off_[4]; }
    void apply(const FrameEffect& e) {
        if (!e.enters) return;
        known_.set(5, true);
        off_[5] = off_[4] + e.frame;
        off_[4] += e.stack;
        low_ = std::min(low_, off_[4]);
    }
    void endRun(bool returns) {
        if (!settling_) return;
        if (returns) off_[4] = low_;
        settling_ = false;
        for (int i = 0; i < 16; ++i) if (i != 5 && !((i == 4 || i == 3) && x64_)) known_.set(i, false);
    }

private:
    void keepFrame(int reg) { if (reg == 5 && known_[5] && !framed_) { framed_ = true; frame_ = off_[5]; } }
    int id(ZydisRegister r) const { return x64_ ? kRegisters.wide[r] : kRegisters.narrow[r]; }
    void note(i64 off) {
        if (off < first_ || off >= first_ + ptr_ * 24) return;
        args = std::max(args, static_cast<int>((off - first_) / ptr_) + 1);
    }
    void variadicSysv(const Lean& d, const LeanOperand* o) {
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
    bool x64_, sysv_, settling_ = true, spilled_ = false, testsAl_ = false, raxSet_ = false, framed_ = false, sized_ = false;
    int  ptr_, va_ = -1, gpOffset_ = -1, gpFirst_ = -1;
    i64  first_;
    i64  size_ = 0, low_ = 0, frame_ = 0;
    struct Regs {
        u16 all = 0;
        bool operator[](int r) const { return all >> r & 1; }
        void set(int r, bool on) { all = static_cast<u16>((all & ~(1u << r)) | static_cast<u32>(on) << r); }
    } known_;
    i64  off_[16] = {};
};

template <class D, class O>
static bool impossible(const D& d, const O* o, bool x64, bool user) {
    switch (d.meta.category) {
        case ZYDIS_CATEGORY_RET:
            return d.mnemonic == ZYDIS_MNEMONIC_RET && d.operand_count_visible == 1 && (o[0].imm.value.u % (x64 ? 8 : 4) || (x64 && d.meta.branch_type == ZYDIS_BRANCH_TYPE_FAR));
        case ZYDIS_CATEGORY_IO: case ZYDIS_CATEGORY_IOSTRINGOP:
            return user && d.opcode != 0xED;
        default: break;
    }
    if (user && ((d.attributes & ZYDIS_ATTRIB_IS_PRIVILEGED && d.mnemonic != ZYDIS_MNEMONIC_HLT) || d.mnemonic == ZYDIS_MNEMONIC_CLI || d.mnemonic == ZYDIS_MNEMONIC_STI)) return true;
    if (!x64 || d.mnemonic == ZYDIS_MNEMONIC_LEA || d.mnemonic == ZYDIS_MNEMONIC_NOP) return false;
    if (d.operand_count_visible && o[0].type == ZYDIS_OPERAND_TYPE_REGISTER && (o[0].reg.value == ZYDIS_REGISTER_ESP || o[0].reg.value == ZYDIS_REGISTER_SP || o[0].reg.value == ZYDIS_REGISTER_SPL) &&
        (o[0].actions & ZYDIS_OPERAND_ACTION_MASK_WRITE))
        switch (d.mnemonic) {
            case ZYDIS_MNEMONIC_ROL: case ZYDIS_MNEMONIC_ROR: case ZYDIS_MNEMONIC_RCL: case ZYDIS_MNEMONIC_RCR: case ZYDIS_MNEMONIC_SHL: case ZYDIS_MNEMONIC_SHR: case ZYDIS_MNEMONIC_SAR:
            case ZYDIS_MNEMONIC_ADC: case ZYDIS_MNEMONIC_SBB: case ZYDIS_MNEMONIC_OR: case ZYDIS_MNEMONIC_XOR: case ZYDIS_MNEMONIC_NOT: case ZYDIS_MNEMONIC_NEG: case ZYDIS_MNEMONIC_IMUL: return true;
            default: break;
        }
    for (int i = 0; i < d.operand_count_visible; ++i) {
        if (o[i].type != ZYDIS_OPERAND_TYPE_MEMORY || o[i].mem.base != ZYDIS_REGISTER_NONE || o[i].mem.index != ZYDIS_REGISTER_NONE || d.address_width != 64) continue;
        const i64 at = o[i].mem.disp.value;
        if (static_cast<i64>(static_cast<u64>(at) << 16) >> 16 != at || (user && at < -0x10000)) return true;
    }
    return false;
}

static bool dependsOnValues(const Lean& d, const LeanOperand* o) {
    if (d.mnemonic == ZYDIS_MNEMONIC_OR || d.mnemonic == ZYDIS_MNEMONIC_AND || d.mnemonic == ZYDIS_MNEMONIC_RET) return d.raw.imm[0].size != 0;
    return std::any_of(o, o + d.operand_count_visible, [](const LeanOperand& x) {
        return x.type == ZYDIS_OPERAND_TYPE_MEMORY && x.mem.base == ZYDIS_REGISTER_NONE && x.mem.index == ZYDIS_REGISTER_NONE;
    });
}

static bool newer(const u8* p, size_t n, bool x64) {
    size_t i = 0;
    while (i < n && i < 14 && (p[i] == 0x66 || p[i] == 0xF2 || p[i] == 0xF3 || p[i] == 0x2E || p[i] == 0x36 || p[i] == 0x3E || p[i] == 0x26 || p[i] == 0x64 || p[i] == 0x65 || p[i] == 0x67 || p[i] == 0xF0)) ++i;
    if (x64 && i < n && (p[i] & 0xF0) == 0x40) ++i;
    if (i + 1 >= n) return false;
    return p[i] == 0x62 || p[i] == 0xC4 || p[i] == 0xC5 || (x64 && p[i] == 0xD5) || (p[i] == 0x0F && (p[i + 1] == 0x38 || p[i + 1] == 0x3A || p[i + 1] == 0x01 || p[i + 1] == 0xAE || p[i + 1] == 0xC7));
}

struct RawInsn { VA va; ZydisDecodedInstruction d; ZydisDecodedOperand ops[4]; };

static bool sameReg(ZydisMachineMode m, ZydisRegister a, ZydisRegister b) {
    return a != ZYDIS_REGISTER_NONE && b != ZYDIS_REGISTER_NONE &&
           ZydisRegisterGetLargestEnclosing(m, a) == ZydisRegisterGetLargestEnclosing(m, b);
}

static bool writesReg(ZydisMachineMode m, const RawInsn& r, ZydisRegister reg) {
    return r.d.operand_count_visible > 0 && r.ops[0].type == ZYDIS_OPERAND_TYPE_REGISTER &&
           (r.ops[0].actions & ZYDIS_OPERAND_ACTION_MASK_WRITE) && sameReg(m, r.ops[0].reg.value, reg);
}

struct Loaded { int reg; VA value; };

static bool passesOn(const Image& img, VA va) {
    if (!img.vaInImage(va, 8)) return false;
    const u8* p = img.ptrFromVA(va);
    return p[0] == 0x51 && p[1] == 0xE8 && p[6] == 0x59 && p[7] == 0xC3;
}

static bool sameMemory(const ZydisDecodedOperand& a, const ZydisDecodedOperand& b) {
    return a.type == ZYDIS_OPERAND_TYPE_MEMORY && b.type == ZYDIS_OPERAND_TYPE_MEMORY && a.size == b.size && a.mem.segment == b.mem.segment && a.mem.base == b.mem.base &&
           a.mem.index == b.mem.index && a.mem.scale == b.mem.scale && a.mem.disp.value == b.mem.disp.value;
}

template <class Copies>
static bool matchSwitch(const Image& img, const Section& code, const RawInsn& jmp, Copies&& copies,
                        const std::vector<RawInsn>& back, const std::vector<Loaded>& loaded, u32 limit, SwitchTable& out, VA& open, VA& from) {
    const ZydisMachineMode mode = img.is64() ? ZYDIS_MACHINE_MODE_LONG_64 : ZYDIS_MACHINE_MODE_LONG_COMPAT_32;
    VA base = 0, table = 0;
    bool relative = false;
    ZydisRegister idx = ZYDIS_REGISTER_NONE, baseReg = ZYDIS_REGISTER_NONE;
    size_t at = 0;
    VA idxAt = jmp.va;

    std::vector<VA> bases;
    bool guessed = false;
    ZydisRegister tableReg = ZYDIS_REGISTER_NONE;
    const auto addressIn = [&](ZydisRegister reg, size_t from) -> std::optional<VA> {
        for (size_t k = from; k < back.size(); ++k) {
            const RawInsn& r = back[k];
            if (!writesReg(mode, r, reg)) continue;
            if (r.d.mnemonic != ZYDIS_MNEMONIC_LEA || r.ops[1].mem.base != ZYDIS_REGISTER_RIP) break;
            return r.va + r.d.length + (u64)r.ops[1].mem.disp.value;
        }
        return std::nullopt;
    };
    const auto basesOf = [&](ZydisRegister reg) {
        if (const auto a = addressIn(reg, 0)) { bases.assign(1, *a); return; }
        guessed = true;
        for (size_t k = loaded.size(); k-- > 0;)
            if (loaded[k].reg == numberOf(reg) && std::find(bases.begin(), bases.end(), loaded[k].value) == bases.end()) bases.push_back(loaded[k].value);
        if (std::find(bases.begin(), bases.end(), img.imageBase()) == bases.end()) bases.push_back(img.imageBase());
    };

    VA disp = 0;
    u32 step = 4;
    const auto absolute = [&](const RawInsn& r, const ZydisDecodedOperand& op) {
        const auto& m = op.mem;
        if (op.type != ZYDIS_OPERAND_TYPE_MEMORY || m.base != ZYDIS_REGISTER_NONE || m.scale != 8 || !img.lowAddresses()) return false;
        const auto t = memTarget(img, r.va, r.d, op);
        if (!t) return false;
        table = *t;
        idx = m.index;
        idxAt = r.va;
        step = 8;
        return true;
    };
    const auto shared = [&] {
        const RawInsn* load = nullptr;
        ZydisRegister part = jmp.ops[0].reg.value;
        bool summed = false;
        for (size_t k = 0; k < back.size() && k < 12 && !load; ++k) {
            const RawInsn& r = back[k];
            if (!writesReg(mode, r, part)) continue;
            if (r.ops[1].type == ZYDIS_OPERAND_TYPE_MEMORY && r.ops[1].mem.scale == 4 && r.ops[1].mem.disp.has_displacement &&
                (r.d.mnemonic == ZYDIS_MNEMONIC_ADD || (summed && r.d.mnemonic == ZYDIS_MNEMONIC_MOV))) { load = &r; at = k + 1; }
            else if (!summed && r.d.mnemonic == ZYDIS_MNEMONIC_ADD && r.ops[1].type == ZYDIS_OPERAND_TYPE_REGISTER) {
                summed = true;
                for (size_t j = k + 1; j < back.size() && j < 12 && !writesReg(mode, back[j], part); ++j)
                    if (writesReg(mode, back[j], r.ops[1].reg.value) && back[j].ops[1].type == ZYDIS_OPERAND_TYPE_MEMORY && back[j].ops[1].mem.scale == 4) { part = r.ops[1].reg.value; break; }
            } else return false;
        }
        if (!load) return false;
        idx = load->ops[1].mem.index;
        idxAt = load->va;
        disp = static_cast<u64>(load->ops[1].mem.disp.value);
        bases.assign(1, img.imageBase() + img.got());
        relative = true;
        return true;
    };
    if (!img.is64() && img.got() && jmp.ops[0].type == ZYDIS_OPERAND_TYPE_REGISTER && shared()) {
    } else if (!img.is64() && jmp.ops[0].type == ZYDIS_OPERAND_TYPE_REGISTER) {
        const RawInsn* load = nullptr;
        for (size_t k = 0; k < back.size() && k < 12 && !load; ++k)
            if (writesReg(mode, back[k], jmp.ops[0].reg.value)) { load = &back[k]; at = k + 1; }
        if (!load || load->d.mnemonic != ZYDIS_MNEMONIC_MOV || load->ops[1].type != ZYDIS_OPERAND_TYPE_MEMORY || load->ops[1].mem.scale != 4 || load->ops[1].mem.base != ZYDIS_REGISTER_NONE) return false;
        const auto t = memTarget(img, load->va, load->d, load->ops[1]);
        if (!t) return false;
        table = *t;
        idx = load->ops[1].mem.index;
        idxAt = load->va;
    } else if (!img.is64()) {
        const auto& op = jmp.ops[0];
        if (op.type != ZYDIS_OPERAND_TYPE_MEMORY || op.mem.scale != 4 || op.mem.base != ZYDIS_REGISTER_NONE)
            return false;
        auto t = memTarget(img, jmp.va, jmp.d, op);
        if (!t) return false;
        table = *t;
        idx = op.mem.index;
    } else if (absolute(jmp, jmp.ops[0])) {
    } else {
        if (jmp.ops[0].type != ZYDIS_OPERAND_TYPE_REGISTER) return false;
        ZydisRegister target = jmp.ops[0].reg.value;
        size_t add = SIZE_MAX, load = SIZE_MAX;
        ZydisRegister part = target;
        for (size_t k = 0; k < back.size() && k < 12; ++k) {
            const auto& r = back[k];
            if (add == SIZE_MAX) {
                if (!writesReg(mode, r, target)) continue;
                if (r.d.mnemonic == ZYDIS_MNEMONIC_MOV && absolute(r, r.ops[1])) { at = k + 1; break; }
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
        if (step == 4) {
            if (load == SIZE_MAX) return false;
            const auto& m = back[load].ops[1].mem;
            if (back[load].ops[1].size != 32 || m.scale != 4 || m.base == ZYDIS_REGISTER_NONE || m.base == ZYDIS_REGISTER_RIP) return false;
            basesOf(baseReg);
            tableReg = m.base;
            if (!sameReg(mode, tableReg, baseReg))
                if (const auto a = addressIn(tableReg, load + 1)) {
                    if (std::find(bases.begin(), bases.end(), *a) == bases.end()) return false;
                    bases.assign(1, *a);
                }
            disp = (u64)m.disp.value;
            idx = m.index;
            idxAt = back[load].va;
            at = load + 1;
            relative = true;
        }
    }

    VA   byteTable = 0, byteDisp = 0;
    bool bytes = false;
    u32  bound = 0;
    std::vector<ZydisRegister> names{idx};
    auto isIdx = [&](ZydisRegister r) {
        for (auto n : names) if (sameReg(mode, n, r)) return true;
        return false;
    };
    bool nearer = false;
    for (size_t k = at; k < back.size() && k < at + 16; ++k) {
        const auto& r = back[k];
        if (!nearer && k && r.d.mnemonic == ZYDIS_MNEMONIC_CMP && r.ops[1].type == ZYDIS_OPERAND_TYPE_IMMEDIATE && r.ops[0].type == ZYDIS_OPERAND_TYPE_REGISTER &&
            !isIdx(r.ops[0].reg.value) && (back[k - 1].d.mnemonic == ZYDIS_MNEMONIC_JNBE || back[k - 1].d.mnemonic == ZYDIS_MNEMONIC_JNB)) {
            nearer = true;
            if (copies(numberOf(r.ops[0].reg.value), numberOf(idx))) names.push_back(r.ops[0].reg.value);
        }
        if (r.d.mnemonic == ZYDIS_MNEMONIC_CMP && r.ops[1].type == ZYDIS_OPERAND_TYPE_IMMEDIATE &&
            r.ops[0].type == ZYDIS_OPERAND_TYPE_REGISTER && isIdx(r.ops[0].reg.value)) {
            u64 n = r.ops[1].imm.value.u;
            if (n < 1024) bound = (u32)n + 1;
            break;
        }
        if (r.d.operand_count_visible < 2 || !isIdx(r.ops[0].type == ZYDIS_OPERAND_TYPE_REGISTER
                                                   ? r.ops[0].reg.value : ZYDIS_REGISTER_NONE)) continue;
        if (r.d.mnemonic == ZYDIS_MNEMONIC_MOVZX && r.ops[1].type == ZYDIS_OPERAND_TYPE_MEMORY &&
            r.ops[1].size == 8 && !bytes) {
            const auto& m = r.ops[1].mem;
            ZydisRegister j = ZYDIS_REGISTER_NONE;
            if (!img.is64()) {
                auto t = memTarget(img, r.va, r.d, r.ops[1]);
                if (!t) break;
                byteTable = *t;
                j = m.base != ZYDIS_REGISTER_NONE ? m.base : m.index;
            } else {
                const auto isBase = [&](ZydisRegister x) { return sameReg(mode, x, baseReg) || (tableReg != ZYDIS_REGISTER_NONE && sameReg(mode, x, tableReg)); };
                const bool b0 = isBase(m.base), b1 = isBase(m.index);
                if (b0 == b1 || m.scale > 1) break;
                byteDisp = (u64)m.disp.value;
                j = b0 ? m.index : m.base;
            }
            bytes = true;
            if (!relative && !img.vaInImage(byteTable)) { bytes = false; byteTable = 0; break; }
            idx = j;
            idxAt = r.va;
            names.assign(1, j);
        } else if ((r.d.mnemonic == ZYDIS_MNEMONIC_MOV || r.d.mnemonic == ZYDIS_MNEMONIC_MOVSXD) &&
                   r.ops[1].type == ZYDIS_OPERAND_TYPE_REGISTER) {
            names.push_back(r.ops[1].reg.value);
        } else {
            if (!img.is64() && r.d.mnemonic == ZYDIS_MNEMONIC_MOV && k + 2 < back.size() && sameMemory(r.ops[1], back[k + 2].ops[0]) &&
                back[k + 2].d.mnemonic == ZYDIS_MNEMONIC_CMP && back[k + 2].ops[1].type == ZYDIS_OPERAND_TYPE_IMMEDIATE) {
                const u64 n = back[k + 2].ops[1].imm.value.u;
                if (n < 1024 && back[k + 1].d.mnemonic == ZYDIS_MNEMONIC_JNBE) bound = (u32)n + 1;
                if (n < 1024 && back[k + 1].d.mnemonic == ZYDIS_MNEMONIC_JNB) bound = (u32)n;
            }
            break;
        }
    }
    const bool counted = bytes && !bound;
    if (counted && !relative && img.is64()) return false;

    bool nowhere = false;
    auto entry = [&](u32 i, VA& to) {
        RVA at4 = img.vaToRVA(table) + static_cast<u64>(step) * i;
        const u8* p = img.ptrFromRVA(at4);
        if (!p || !img.ptrFromRVA(at4 + step - 1)) return false;
        if (step == 8) {
            u64 v;
            std::memcpy(&v, p, 8);
            const auto t = img.absToVA(at4, v, 8);
            if (t) to = *t;
            return t && img.vaInImage(to) && img.sectionForVA(to) == &code;
        }
        u32 v;
        std::memcpy(&v, p, 4);
        nowhere = relative && img.is64() && !v && base == img.imageBase();
        if (relative) to = base + (u64)(i64)(i32)v;
        else if (auto t = img.absToVA(at4, v, 4)) to = *t;
        else return false;
        return img.vaInImage(to) && img.sectionForVA(to) == &code;
    };
    const auto fill = [&] {
        out.cases.clear();
        from = table;
        open = bound || counted ? 0 : table;
        if (bytes && !img.vaInImage(byteTable)) return false;
        u64 slots = counted && byteTable > table && !(byteTable - table & 3) ? (byteTable - table) / 4 : 0;
        u32 first = 0;
        if (bytes && !relative && !img.is64()) {
            VA to;
            for (slots = 0; slots <= 128 && entry(static_cast<u32>(slots), to) && to + 0x20000 >= jmp.va && to <= jmp.va + 0x20000;) ++slots;
            const VA end = table + slots * 4;
            const bool near = byteTable <= end + 16 && byteTable + 1024 >= end;
            if (counted && !near) return false;
            first = near && byteTable < end ? static_cast<u32>(end - byteTable) : 0;
            if (bound && first >= bound) first = 0;
        }
        if (counted && (slots < 2 || slots > 128)) return false;
        const u32 n = std::min(bound ? bound : 512, limit);
        for (u32 i = first; i < (bound ? n : first + n); ++i) {
            u32 slot = i;
            if (bytes) {
                const u8* p = img.ptrFromVA(byteTable + i);
                if (!p || (counted && *p >= slots)) break;
                slot = *p;
            }
            VA to;
            if (!entry(slot, to)) {
                if ((bound || counted) && std::exchange(nowhere, false)) continue;
                if (bound || counted) return false;
                break;
            }
            const bool far = to > jmp.va + 0x20000 || to + 0x20000 < jmp.va;
            if (guessed && base != img.imageBase() && bound && (to > jmp.va + 0x100000 || to + 0x100000 < jmp.va)) return false;
            if (!bound && !counted && far) break;
            out.cases.push_back({i, to});
        }
        return out.cases.size() >= (guessed && !bound && base != img.imageBase() ? 4u : 2u);
    };
    if (!relative) { if (!fill()) return false; }
    else {
        bool found = false;
        for (size_t k = 0; k < bases.size() && !found; ++k) {
            base = bases[k];
            table = base + disp;
            byteTable = bytes ? base + byteDisp : 0;
            found = fill();
        }
        if (!found) return false;
    }
    if (out.cases.size() < 2) return false;
    out.jmp = jmp.va;
    out.idxAt = idxAt;
    out.idxReg = idx;
    return true;
}

enum : u8 { kKeeps, kSets, kClears, kCallee, kWhat = 3, kReads = 4, kTests = 8, kWrites = 16, kZero = 32 };

struct Analyzer::Worker {
    static constexpr u32 kNone = ~0u;

    class Seen {
    public:
        void clear() {
            count_ = 0;
            if (++round_ < 1u << 13) return;
            std::fill(cells_.begin(), cells_.end(), 0);
            round_ = 1;
        }
        u32 find(u32 rva) const {
            for (size_t i = rva & mask_;; i = (i + 1) & mask_) {
                const u64 c = cells_[i];
                if ((c >> kIndexBits & (1u << 13) - 1) != round_) return kNone;
                if (c >> 32 == rva) return static_cast<u32>(c) & (1u << kIndexBits) - 1;
            }
        }
        void add(u32 rva, u32 index) {
            if (++count_ * 4 > cells_.size()) grow();
            put(static_cast<u64>(rva) << 32 | round_ << kIndexBits | index);
        }

    private:
        static constexpr u32 kIndexBits = 19;
        void put(u64 cell) {
            size_t i = (cell >> 32) & mask_;
            while ((cells_[i] >> kIndexBits & (1u << 13) - 1) == round_) i = (i + 1) & mask_;
            cells_[i] = cell;
        }
        void grow() {
            std::vector<u64> old(cells_.size() * 4, 0);
            old.swap(cells_);
            mask_ = cells_.size() - 1;
            for (u64 c : old) if ((c >> kIndexBits & (1u << 13) - 1) == round_) put(c);
        }
        std::vector<u64> cells_ = std::vector<u64>(4096, 0);
        size_t mask_ = 4095, count_ = 0;
        u32 round_ = 0;
    };

    static constexpr u8 kEnds = 1, kImpossible = 2, kBroken = 4, kFloats = 8, kProbe = 16;
    struct Tag { ArgFx fx; u16 named = 0; u8 rax = 0, ends = 0; };
    struct Run { u32 rva, first, count; };
    struct Edge { u32 from, to; };
    struct Guess { u32 at, since; bool open, stepping; };
    struct Table { u32 jmp, rva, count; };

    struct Known {
        enum : u8 { kDepends = 1, kImpossible = 2, kRefers = 4, kLoads = 8, kProbes = 16, kMoves = 32 };
        ArgFx           fx;
        u32             written = 0, read = 0;
        Constants::Step step;
        u16             frame = 0, reads = 0;
        u8              rax = 0, flags = 0;
    };

    Worker(Bitness bits, const Abi& a, Arena& arena, size_t sections, u32 number)
        : dis(bits), shapes(dis), abi(a), args(a), keep(arena), inSection(sections, 0), index(number), constants(bits == Bitness::Bits64, !a.sysv) {}

    disasm::Disassembler dis;
    disasm::Shapes<Known> shapes;
    const Abi&           abi;
    ArgBits              args;
    Arena&               keep;
    std::vector<char>    inSection;
    u32                  index;

    Constants                       constants;
    std::unordered_map<u32, u8>     fakes;
    std::unordered_map<u32, u32>    limits;
    std::vector<Table>              tables;
    std::vector<u32>                starts;
    std::vector<Loaded>             loaded;
    std::vector<Guess>              guesses;
    std::vector<VA>                 lost, targets, nexts;
    std::vector<Run>                byFirst;
    std::vector<Edge>               arrivals;
    std::vector<char>               doom;
    std::vector<u32>                marked, visit, front;
    u32                             visits = 0;
    size_t                          head = 0;
    bool                            odd = false;

    struct Kind { bool x64, user, loose; };
    Known learn(const Lean& d, const LeanOperand* o, FlowKind flow, const Kind& kind) const {
        Known k;
        const auto reg = [&](int i) { return i < d.operand_count_visible && o[i].type == ZYDIS_OPERAND_TYPE_REGISTER; };
        const Effects e = effectsOf(args, d, o);
        const auto m = d.mnemonic;
        k.fx = e.fx;
        k.reads = e.fx.rd;
        k.written = e.written;
        k.read = m == ZYDIS_MNEMONIC_NOP ? 0 : e.read;
        if (m == ZYDIS_MNEMONIC_NOP) k.fx.rd = 0;
        else if (m == ZYDIS_MNEMONIC_PUSH || m == ZYDIS_MNEMONIC_XCHG || (m == ZYDIS_MNEMONIC_MOV && o[0].type == ZYDIS_OPERAND_TYPE_MEMORY && numberOf(o[0].mem.base) == 4)) k.fx.rd &= ~abi.extras();
        if (flow != FlowKind::Call && flow != FlowKind::Jump && e.written & 1) k.rax = m == ZYDIS_MNEMONIC_POP ? kClears : kSets;
        if (e.raxRead && flow != FlowKind::Return && m != ZYDIS_MNEMONIC_PUSH) {
            const bool same = o[0].type == ZYDIS_OPERAND_TYPE_REGISTER && o[1].type == ZYDIS_OPERAND_TYPE_REGISTER && o[0].reg.value == o[1].reg.value;
            k.rax |= same && (m == ZYDIS_MNEMONIC_XOR || m == ZYDIS_MNEMONIC_SUB) ? kZero : kReads;
            if (o[0].type == ZYDIS_OPERAND_TYPE_REGISTER && numberOf(o[0].reg.value) == 0 && (m == ZYDIS_MNEMONIC_TEST || m == ZYDIS_MNEMONIC_CMP)) k.rax |= kTests;
        }
        if (e.stores) k.rax |= kWrites;
        if (impossible(d, o, kind.x64, kind.user)) k.flags |= Known::kImpossible;
        if (dependsOnValues(d, o)) k.flags |= Known::kDepends;
        if (m == ZYDIS_MNEMONIC_SUB && reg(0) && reg(1) && o[0].reg.value == (kind.x64 ? ZYDIS_REGISTER_RSP : ZYDIS_REGISTER_ESP) && o[1].reg.value == (kind.x64 ? ZYDIS_REGISTER_RAX : ZYDIS_REGISTER_EAX)) k.flags |= Known::kProbes;
        if (m == ZYDIS_MNEMONIC_LEA && o[1].mem.base == ZYDIS_REGISTER_RIP) k.flags |= Known::kLoads;
        if (m == ZYDIS_MNEMONIC_MOV && reg(0) && reg(1)) k.flags |= Known::kMoves;
        for (int i = 0; i < d.operand_count_visible; ++i) {
            const LeanOperand& x = o[i];
            bool may = false;
            if (x.type == ZYDIS_OPERAND_TYPE_MEMORY)
                may = !kind.x64 || kind.loose || x.mem.base == ZYDIS_REGISTER_RIP || x.mem.base == ZYDIS_REGISTER_EIP || (x.mem.base == ZYDIS_REGISTER_NONE && x.mem.index == ZYDIS_REGISTER_NONE);
            else if (x.type == ZYDIS_OPERAND_TYPE_IMMEDIATE) may = !x.imm.is_relative && (!kind.x64 || kind.loose || d.raw.imm[0].size == 64);
            if (may) k.flags |= Known::kRefers;
        }
        k.frame = FrameTracker::regsOf(d, o, kind.x64 && !abi.sysv);
        k.step = Constants::stepOf(d, o);
        return k;
    }

    disasm::Shapes<Known>::Shape decode(VA va, const u8* code, size_t avail, Instruction& out, const Kind& kind) {
        const auto shape = shapes.decode(va, code, avail, out);
        if (shape && (shape.fresh || shape.extra->flags & Known::kDepends)) *shape.extra = learn(*shape.d, shape.operands, out.flow, kind);
        return shape;
    }

    Seen                     seen;
    std::vector<Instruction> insns;
    std::vector<Tag>         tags, sorted;
    std::vector<Run>         runs;
    std::vector<VA>          leaders, work, calls;
    std::vector<FrameTracker::State> states;
    std::vector<u32>         pieces;
    std::vector<RawInsn>     back;
    std::vector<u32>         pos, startOf;
    std::vector<char>        leads;
    std::vector<u64>         order;
    std::vector<BasicBlock>  blocks;
    std::vector<Edge>        edges;
    std::vector<u32>         succAt, predAt, preds, stamp, directs, directAt, from;
    std::vector<u16>         untouched;
    std::vector<char>        queued, comesBack;
    std::vector<u32>         reached, open, next, done;
    std::vector<std::pair<u32, u8>> todo;
    u32                      stamps = 0;

    std::vector<XrefRec>  xrefs;
    std::vector<DataItem> data;
    std::vector<Image::Based> based;
    std::vector<Pass>     passes, handed;
    std::vector<VA>       used, fresh;
    Tails                 tails;
    std::vector<RaxWay>   ways;
    std::vector<u32>      ends, goes;
    std::vector<Site>     sites;
};

Analyzer::Analyzer(Program& prog, ThreadPool& pool) : prog_(prog), pool_(pool) {}
Analyzer::~Analyzer() = default;

bool Analyzer::isDead(VA va) const {
    const u64 page = (va - prog_.image()->imageBase()) >> 12;
    return (page >= reach_ >> 12 || deadPages_[page >> 6] >> (page & 63) & 1) && dead_.has(va);
}

void Analyzer::touch(u32 rva) { std::atomic_ref<u64>(touched_[rva >> 6]).fetch_or(1ull << (rva & 63), std::memory_order_relaxed); }

void Analyzer::findBased(const Function& fn, Worker& w) {
    struct State { u32 v[8] = {}; u8 known = 0; i32 sp = 0; bool seen = false; };
    using Kept = std::map<std::pair<bool, i32>, std::optional<u32>>;
    const Image& img = *prog_.image();
    const u32 count = static_cast<u32>(w.blocks.size());
    std::vector<State> in(count);
    Kept kept;
    ZydisDecodedInstruction d;
    ZydisDecodedOperand o[ZYDIS_MAX_OPERAND_COUNT];
    const auto run = [&](u32 b, State s, Kept* stores, const auto& use) {
        const BasicBlock& block = w.blocks[b];
        for (u32 k = block.firstInsn; k < block.firstInsn + block.insnCount; ++k) {
            const Instruction& insn = fn.insns[k];
            if (!w.dis.reDecode(insn, d, o)) continue;
            const auto gpr = [&](const ZydisDecodedOperand& op) { const int n = op.type == ZYDIS_OPERAND_TYPE_REGISTER ? numberOf(op.reg.value) : -1; return n < 8 ? n : -1; };
            const auto set = [&](int r, std::optional<u32> v) { if (v) { s.v[r] = *v; s.known |= 1 << r; } else s.known &= ~(1 << r); };
            const auto has = [&](int r) { return r >= 0 && r < 8 && (s.known >> r & 1); };
            const auto key = [&](const ZydisDecodedOperand& op) -> std::optional<std::pair<bool, i32>> {
                if (op.type != ZYDIS_OPERAND_TYPE_MEMORY || op.mem.index != ZYDIS_REGISTER_NONE || op.size != 32) return std::nullopt;
                if (op.mem.base == ZYDIS_REGISTER_ESP) return std::pair{false, s.sp + static_cast<i32>(op.mem.disp.value)};
                if (op.mem.base == ZYDIS_REGISTER_EBP && !has(5)) return std::pair{true, static_cast<i32>(op.mem.disp.value)};
                return std::nullopt;
            };
            use(insn, d, o, s);
            if (insn.isCall()) {
                s.known &= ~7;
                if (!insn.hasTarget) continue;
                if (insn.target == insn.fallthrough()) { s.sp -= 4; if (stores) (*stores)[{false, s.sp}] = static_cast<u32>(insn.target - img.imageBase()); }
                else if (const int r = img.pcThunk(insn.target); r >= 0) set(r, static_cast<u32>(insn.fallthrough() - img.imageBase()));
                continue;
            }
            const int to = d.operand_count_visible ? gpr(o[0]) : -1;
            const bool whole = to >= 0 && o[0].size == 32;
            const u32 imm = d.operand_count_visible > 1 && o[1].type == ZYDIS_OPERAND_TYPE_IMMEDIATE ? static_cast<u32>(o[1].imm.value.u) : 0;
            const bool fixed = d.operand_count_visible > 1 && o[1].type == ZYDIS_OPERAND_TYPE_IMMEDIATE;
            switch (d.mnemonic) {
                case ZYDIS_MNEMONIC_PUSH: s.sp -= 4; continue;
                case ZYDIS_MNEMONIC_POP: {
                    s.sp += 4;
                    const bool after = k > 0 && fn.insns[k - 1].isCall() && fn.insns[k - 1].hasTarget && fn.insns[k - 1].target == insn.address;
                    if (to >= 0) set(to, after ? std::optional<u32>(static_cast<u32>(insn.address - img.imageBase())) : std::nullopt);
                    continue;
                }
                case ZYDIS_MNEMONIC_ADD: case ZYDIS_MNEMONIC_SUB:
                    if (to == 4 && fixed) { s.sp += d.mnemonic == ZYDIS_MNEMONIC_ADD ? static_cast<i32>(imm) : -static_cast<i32>(imm); continue; }
                    if (whole && has(to) && fixed) { s.v[to] += d.mnemonic == ZYDIS_MNEMONIC_ADD ? imm : 0u - imm; continue; }
                    break;
                case ZYDIS_MNEMONIC_LEA:
                    if (whole && o[1].mem.index == ZYDIS_REGISTER_NONE && has(numberOf(o[1].mem.base))) { set(to, s.v[numberOf(o[1].mem.base)] + static_cast<u32>(o[1].mem.disp.value)); continue; }
                    break;
                case ZYDIS_MNEMONIC_MOV:
                    if (whole && gpr(o[1]) >= 0) { set(to, has(gpr(o[1])) ? std::optional<u32>(s.v[gpr(o[1])]) : std::nullopt); if (to == 4) s.sp = 0; continue; }
                    if (whole)
                        if (const auto from = key(o[1])) {
                            const auto it = kept.find(*from);
                            set(to, it == kept.end() ? std::nullopt : it->second);
                            continue;
                        }
                    break;
                default: break;
            }
            for (int i = 0; i < d.operand_count; ++i) {
                if (!(o[i].actions & ZYDIS_OPERAND_ACTION_MASK_WRITE)) continue;
                if (const int r = gpr(o[i]); r == 4) s.sp = 0; else if (r >= 0) set(r, std::nullopt);
                if (const auto at = stores ? key(o[i]) : std::nullopt) {
                    const int r = d.mnemonic == ZYDIS_MNEMONIC_MOV ? gpr(o[1]) : -1;
                    const std::optional<u32> v = has(r) ? std::optional<u32>(s.v[r]) : std::nullopt;
                    if (const auto [it, fresh] = stores->try_emplace(*at, v); !fresh && it->second != v) it->second = std::nullopt;
                }
            }
        }
        return s;
    };
    const auto nothing = [](auto&&...) {};
    for (int round = 0; round < 4; ++round) {
        std::fill(in.begin(), in.end(), State{});
        i32 deep = 0;
        for (int phase = 0; phase < 2; ++phase) {
            w.open.clear();
            for (u32 b = count; b-- > 0;)
                if (!in[b].seen && (phase || w.blocks[b].start == fn.entry)) {
                    if (phase && w.predAt[b] != w.predAt[b + 1]) continue;
                    in[b].seen = true;
                    in[b].sp = phase ? deep : 0;
                    w.open.push_back(b);
                }
            while (!w.open.empty()) {
                const u32 b = w.open.back();
                w.open.pop_back();
                const State out = run(b, in[b], nullptr, nothing);
                deep = std::min(deep, out.sp);
                for (u32 k = w.succAt[b]; k < w.succAt[b + 1]; ++k) {
                    State& t = in[w.edges[k].to];
                    const u8 was = t.known;
                    if (!t.seen) { t = out; t.seen = true; w.open.push_back(w.edges[k].to); continue; }
                    for (int r = 0; r < 8; ++r) if (!(out.known >> r & 1) || out.v[r] != t.v[r]) t.known &= ~(1 << r);
                    if (t.known != was) w.open.push_back(w.edges[k].to);
                }
            }
        }
        Kept now;
        for (u32 b = 0; b < count; ++b) if (in[b].seen) run(b, in[b], &now, nothing);
        std::erase_if(now, [](const auto& e) { return !e.second; });
        if (now == kept) break;
        kept = std::move(now);
    }
    const auto use = [&](const Instruction& insn, const ZydisDecodedInstruction& di, const ZydisDecodedOperand* op, const State& s) {
        const u32 rva = static_cast<u32>(insn.address - img.imageBase());
        for (int i = 0; i < di.operand_count_visible; ++i) {
            const auto& m = op[i].mem;
            if (op[i].type != ZYDIS_OPERAND_TYPE_MEMORY || m.segment == ZYDIS_REGISTER_FS || m.segment == ZYDIS_REGISTER_GS) continue;
            const int base = numberOf(m.base), index = numberOf(m.index);
            const bool byBase = base >= 0 && base < 8 && base != 4 && (s.known >> base & 1);
            const bool byIndex = !byBase && m.scale == 1 && index >= 0 && index < 8 && (s.known >> index & 1);
            if (!byBase && !byIndex) continue;
            const u32 to = s.v[byBase ? base : index] + static_cast<u32>(m.disp.value);
            if (to >= img.imageSize() || img.stubAt(insn.address)) continue;
            const bool lea = m.type == ZYDIS_MEMOP_TYPE_AGEN, write = (op[i].actions & ZYDIS_OPERAND_ACTION_MASK_WRITE) != 0;
            w.based.push_back({rva, to, byIndex});
            w.data.push_back({to, lea ? static_cast<u8>(kAccAddr) : accessBit(op[i].size)});
            w.xrefs.push_back({to, rva, lea ? XrefKind::Offset : write ? XrefKind::Write : XrefKind::Read});
            break;
        }
    };
    for (u32 b = 0; b < count; ++b) if (in[b].seen) run(b, in[b], nullptr, use);
}

void Analyzer::findHidden(const Function& fn, Worker& w) {
    enum Kind : u8 { Set, Move, Kill, Use, Save, Load };
    struct Op { u32 at, value; u16 mask; Kind kind; u8 to, from, access; bool array; };
    struct State { u32 v[16] = {}; u16 known = 0, odd = 0, mixed = 0; };
    struct Slot { u32 value = 0; bool known = false, odd = false, mixed = false; };
    const Image& img = *prog_.image();
    const VA base = img.imageBase();
    const auto isData = [&](VA va) { const Section* s = img.sectionForVA(va); return s && !s->executable; };
    if (std::none_of(w.loaded.begin(), w.loaded.end(), [&](const Loaded& l) { return l.value & 3 && isData(l.value); })) return;

    const u32 count = static_cast<u32>(w.blocks.size());
    std::vector<Op> ops;
    std::vector<u32> first(count + 1);
    std::unordered_map<u64, u32> slotAt;
    ZydisDecodedInstruction d;
    ZydisDecodedOperand o[ZYDIS_MAX_OPERAND_COUNT];
    for (u32 b = 0; b < count; ++b) {
        first[b] = static_cast<u32>(ops.size());
        for (u32 k = w.blocks[b].firstInsn; k < w.blocks[b].firstInsn + w.blocks[b].insnCount; ++k) {
            const Instruction& insn = fn.insns[k];
            if (!w.dis.reDecode(insn, d, o)) continue;
            const u32 rva = static_cast<u32>(insn.address - base);
            const auto whole = [&](int i) { const int n = i < d.operand_count_visible && o[i].type == ZYDIS_OPERAND_TYPE_REGISTER && o[i].size == 64 ? numberOf(o[i].reg.value) : -1; return n < 16 ? n : -1; };
            const auto plain = [&](ZydisRegister r) { const int n = numberOf(r); return n >= 0 && n < 16 && n != 4 ? n : -1; };
            const auto slot = [&](int i) -> std::optional<u32> {
                const auto& m = o[i].mem;
                if (o[i].type != ZYDIS_OPERAND_TYPE_MEMORY || o[i].size != 64 || m.index != ZYDIS_REGISTER_NONE || (m.base != ZYDIS_REGISTER_RSP && m.base != ZYDIS_REGISTER_RBP)) return std::nullopt;
                return slotAt.try_emplace(static_cast<u64>(m.base == ZYDIS_REGISTER_RBP) << 32 | static_cast<u32>(m.disp.value), static_cast<u32>(slotAt.size())).first->second;
            };
            for (int i = 0; i < d.operand_count_visible; ++i) {
                const auto& m = o[i].mem;
                if (o[i].type != ZYDIS_OPERAND_TYPE_MEMORY || m.type == ZYDIS_MEMOP_TYPE_AGEN || m.segment == ZYDIS_REGISTER_FS || m.segment == ZYDIS_REGISTER_GS || plain(m.base) < 0 || (m.index != ZYDIS_REGISTER_NONE && m.scale == 1)) continue;
                const u8 access = static_cast<u8>(accessBit(o[i].size) | (o[i].actions & ZYDIS_OPERAND_ACTION_MASK_WRITE ? kAccWrite : 0));
                ops.push_back({rva, static_cast<u32>(m.disp.value), 0, Use, 0, static_cast<u8>(plain(m.base)), access, m.index != ZYDIS_REGISTER_NONE});
            }
            u16 mask = insn.isCall() ? static_cast<u16>(w.abi.scratch) : d.meta.category == ZYDIS_CATEGORY_SYSCALL ? 1 : 0;
            for (int i = 0; i < d.operand_count; ++i)
                if (o[i].type == ZYDIS_OPERAND_TYPE_REGISTER && o[i].actions & ZYDIS_OPERAND_ACTION_MASK_WRITE)
                    if (const int n = numberOf(o[i].reg.value); n >= 0 && n < 16) mask |= 1 << n;
            if (d.operand_count_visible && o[0].actions & ZYDIS_OPERAND_ACTION_MASK_WRITE)
                if (const auto at = slot(0)) ops.push_back({rva, *at, 0, Save, 0, static_cast<u8>(d.mnemonic == ZYDIS_MNEMONIC_MOV && whole(1) >= 0 ? whole(1) : 4), 0, false});
            if (!mask) continue;
            if (const int to = whole(0); to >= 0 && to != 4) {
                const auto keep = [&](Kind kind, int from, u64 value) { ops.push_back({rva, static_cast<u32>(value), 0, kind, static_cast<u8>(to), static_cast<u8>(from), 0, false}); };
                const auto m = d.mnemonic;
                if (m == ZYDIS_MNEMONIC_LEA && o[1].mem.base == ZYDIS_REGISTER_RIP) { keep(Set, 0, insn.fallthrough() + static_cast<u64>(o[1].mem.disp.value) - base); continue; }
                if (m == ZYDIS_MNEMONIC_LEA && o[1].mem.index == ZYDIS_REGISTER_NONE && plain(o[1].mem.base) >= 0) { keep(Move, plain(o[1].mem.base), static_cast<u64>(o[1].mem.disp.value)); continue; }
                if (m == ZYDIS_MNEMONIC_MOV && whole(1) >= 0) { keep(Move, whole(1), 0); continue; }
                if (m == ZYDIS_MNEMONIC_MOV) if (const auto at = slot(1)) { keep(Load, 0, *at); continue; }
                if ((m == ZYDIS_MNEMONIC_ADD || m == ZYDIS_MNEMONIC_SUB) && o[1].type == ZYDIS_OPERAND_TYPE_IMMEDIATE) { keep(Move, to, m == ZYDIS_MNEMONIC_ADD ? o[1].imm.value.u : 0 - o[1].imm.value.u); continue; }
            }
            if (ops.size() > first[b] && ops.back().kind == Kill) ops.back().mask |= mask;
            else ops.push_back({rva, 0, mask, Kill, 0, 0, 0, false});
        }
    }
    first[count] = static_cast<u32>(ops.size());

    std::vector<Slot> slots(slotAt.size());
    const auto run = [&](u32 b, State s, const auto& use) {
        const auto put = [&](u8 r, bool known, bool mixed, u32 value, bool odd) {
            const u16 bit = static_cast<u16>(1u << r);
            s.known = known ? s.known | bit : s.known & ~bit;
            s.mixed = mixed ? s.mixed | bit : s.mixed & ~bit;
            s.odd = odd ? s.odd | bit : s.odd & ~bit;
            s.v[r] = value;
        };
        for (u32 k = first[b]; k < first[b + 1]; ++k) {
            const Op& op = ops[k];
            const bool known = s.known >> op.from & 1, mixed = s.mixed >> op.from & 1, odd = s.odd >> op.from & 1;
            switch (op.kind) {
                case Set: put(op.to, true, false, op.value, op.value & 3); break;
                case Move: put(op.to, known, mixed, s.v[op.from] + op.value, odd); break;
                case Load: put(op.to, slots[op.value].known, slots[op.value].mixed, slots[op.value].value, slots[op.value].odd); break;
                case Kill: s.known &= ~op.mask; s.mixed &= ~op.mask; break;
                default: if (known || op.kind == Save) use(op, s.v[op.from] + (op.kind == Use ? op.value : 0), odd, known); break;
            }
        }
        return s;
    };
    std::vector<State> in;
    std::vector<char> waits;
    for (int round = 0; round < 4; ++round) {
        in.assign(count, {});
        waits.assign(count, 1);
        w.open.clear();
        for (u32 b = count; b-- > 0;) w.open.push_back(b);
        while (!w.open.empty()) {
            const u32 b = w.open.back();
            w.open.pop_back();
            waits[b] = 0;
            const State out = run(b, in[b], [](auto&&...) {});
            for (u32 k = w.succAt[b]; k < w.succAt[b + 1]; ++k) {
                const u32 next = w.edges[k].to;
                State& t = in[next];
                const u16 known = t.known, mixed = t.mixed;
                for (int r = 0; r < 16; ++r) {
                    const u16 bit = static_cast<u16>(1u << r);
                    if (t.mixed & bit || !((out.known | out.mixed) & bit)) continue;
                    if (out.mixed & bit || (t.known & bit && t.v[r] != out.v[r])) { t.mixed |= bit; t.known &= ~bit; }
                    else if (!(t.known & bit)) { t.known |= bit; t.v[r] = out.v[r]; t.odd = static_cast<u16>((t.odd & ~bit) | (out.odd & bit)); }
                }
                if ((t.known != known || t.mixed != mixed) && !waits[next]) { waits[next] = 1; w.open.push_back(next); }
            }
        }
        std::vector<Slot> now(slots.size());
        for (u32 b = 0; b < count && !now.empty(); ++b)
            run(b, in[b], [&](const Op& op, u32 value, bool odd, bool known) {
                if (op.kind != Save) return;
                Slot& at = now[op.value];
                if (!known || at.mixed || (at.known && at.value != value)) at = {0, false, false, true};
                else at = {value, true, odd, false};
            });
        const bool same = std::equal(now.begin(), now.end(), slots.begin(), [](const Slot& x, const Slot& y) { return x.known == y.known && x.value == y.value; });
        slots = std::move(now);
        if (same) break;
    }

    const size_t xrefsFrom = w.xrefs.size(), dataFrom = w.data.size();
    u32 hidden = 0;
    for (u32 b = 0; b < count; ++b)
        run(b, in[b], [&](const Op& op, u32 to, bool odd, bool) {
            if (op.kind != Use || to >= img.imageSize() || !isData(base + to)) return;
            const bool even = !(to & (op.access & (kAcc8 | kAcc16) ? 7 : op.access & kAcc4 ? 3 : op.access & kAcc2 ? 1 : 0));
            hidden += odd && even && !op.array && op.access & (kAcc4 | kAcc8);
            if (even) w.data.push_back({to, static_cast<u8>(op.access & ~kAccWrite)});
            w.xrefs.push_back({to, op.at, op.access & kAccWrite ? XrefKind::Write : XrefKind::Read});
        });
    if (!hidden) { w.xrefs.resize(xrefsFrom); w.data.resize(dataFrom); }
}

Analyzer::Item Analyzer::analyzeOne(Function& fn, Worker& w) {
    constexpr u32 kNone = Worker::kNone;
    static constexpr size_t kMaxInsns = 300000;

    const VA entry = fn.entry;
    Item item;
    item.worker = w.index;
    item.fresh = static_cast<u32>(w.fresh.size());
    item.data = static_cast<u32>(w.data.size());
    item.ways = static_cast<u32>(w.ways.size());
    item.refs = static_cast<u32>(w.xrefs.size());
    item.passes = static_cast<u32>(w.passes.size());
    item.used = static_cast<u32>(w.used.size());
    item.handed = static_cast<u32>(w.handed.size());
    item.tails = static_cast<u32>(w.tails.size());
    item.goes = static_cast<u32>(w.goes.size());
    item.sites = static_cast<u32>(w.sites.size());

    const Image& img = *prog_.image();
    const VA     base = img.imageBase();
    const bool   x64 = img.is64(), onUnix = img.isUnix(), narrow = !x64 && img.format() == Format::PE;
    const Disassembler& dis = w.dis;

    const size_t xrefsFrom = w.xrefs.size(), dataFrom = w.data.size();
    const bool   user = img.format() != Format::PE || img.subsystem() != 1;
    u32 wrote = 0, saved = 0, early = 0;
    std::array<i8, 16> lent;
    lent.fill(-1);
    bool lends = false;
    const Worker::Kind kind{x64, user, img.lowAddresses() || img.hasBased()};
    FrameTracker frame(x64, w.abi);
    bool         wide = false, strict = false, apart = true, guarded = false, pc = false;

    const auto start = [&] {
        w.seen.clear();
        w.insns.clear();
        w.tags.clear();
        w.runs.clear();
        w.guesses.clear();
        w.tables.clear();
        w.starts.clear();
        w.loaded.clear();
        w.lost.clear();
        w.calls.clear();
        w.pieces.clear();
        w.xrefs.resize(xrefsFrom);
        w.data.resize(dataFrom);
        w.tails.resize(item.tails);
        w.leaders.assign(1, entry);
        w.nexts.clear();
        w.work.assign(1, entry);
        w.states.assign(1, FrameTracker(x64, w.abi).state());
        w.head = 0;
        w.odd = guarded = pc = false;
        fn.switches.clear();
        fn.hasUnresolvedIndirect = fn.cut = false;
        fn.slot = 0;
        fn.clobbers = wrote = saved = early = 0;
        lent.fill(-1);
        lends = false;
        fn.retPop = 0;
        frame = FrameTracker(x64, w.abi);
        if (!extra_.empty())
            if (auto more = extra_.find(entry); more != extra_.end())
                for (VA v : more->second) { w.leaders.push_back(v); w.work.insert(wide ? w.work.end() : w.work.begin(), v); w.states.insert(wide ? w.states.end() : w.states.begin(), FrameTracker::State{}); }
    };

    const auto begins = [&](VA va) {
        const auto& all = img.functionStarts();
        const auto& parts = img.pieces();
        const u32   rva = static_cast<u32>(img.vaToRVA(va));
        const auto  it = std::lower_bound(all.begin(), all.end(), rva);
        const auto  part = std::lower_bound(parts.begin(), parts.end(), std::pair<u32, u32>(rva, 0));
        if (it == all.end() && part == parts.end()) return false;
        const VA    next = img.rvaToVA(std::min(it == all.end() ? ~0u : *it, part == parts.end() ? ~0u : part->first));
        Instruction pad;
        while (va < next && next - va < 16 && dis.decode(va, img.ptrFromVA(va), next - va, pad) && pad.mnemonic == ZYDIS_MNEMONIC_NOP) va += pad.length;
        return va == next;
    };

    const auto indexOf = [&](VA va) {
        const u64 rva = va - base;
        return rva >> 32 ? kNone : w.seen.find(static_cast<u32>(rva));
    };
    const auto other = [&](VA target) { return target != entry && known_.has(target); };

    const Section* sec = nullptr;
    VA             secFrom = 0, secTo = 0;
    const auto enter = [&](VA va) {
        if (sec && apart_ && va >= secFrom && va < secTo) return true;
        sec = img.sectionForVA(va);
        if (!sec || !sec->executable) { sec = nullptr; return false; }
        secFrom = base + sec->rva;
        secTo = std::min<VA>(secFrom + (sec->virtualSize ? sec->virtualSize : sec->rawSize), base + img.imageSize());
        return va < secTo;
    };

    u32 partFrom = 0, partTo = narrow || onUnix || ranges_.empty() ? ~0u : 0;
    const auto crosses = [&](u32 rva, u32 size) {
        if (rva >= partFrom && rva < partTo) return rva + size > partTo;
        const auto next = std::upper_bound(ranges_.begin(), ranges_.end(), rva, [](u32 v, const Range& r) { return v < r.begin; });
        partFrom = next == ranges_.begin() ? 0 : std::prev(next)->begin;
        partTo = next == ranges_.end() ? ~0u : next->begin;
        if (next != ranges_.begin()) (rva < std::prev(next)->end ? partTo : partFrom) = std::prev(next)->end;
        return rva + size > partTo;
    };

    const auto strays = [&](u32 rva, const Instruction& in, const Lean& d) {
        const u64 to = in.target - base;
        if (!strict || !in.hasTarget || d.raw.imm[0].size != 8 || narrow || onUnix || ranges_.empty() || (to >= partFrom && to < partTo) || to >> 32) return false;
        const u32 here = ownerOf(rva), there = ownerOf(static_cast<u32>(to));
        return here && there && here != there;
    };

    bool walking = false;
    const auto reach = [&](VA to) { w.work.push_back(to); w.states.push_back(walking ? frame.state() : FrameTracker::State{}); };

    const auto follow = [&](const Instruction& in, bool target) {
        const VA to = target ? in.target : in.fallthrough();
        if (target && img.vaInImage(to)) w.xrefs.push_back({static_cast<u32>(to - base), static_cast<u32>(in.address - base), XrefKind::Branch});
        (target ? w.leaders : w.nexts).push_back(to);
        if (!target || !other(to)) reach(to);
    };

    const auto elsewhere = [&](VA to) {
        const u64 rva = to - base;
        if (narrow) return to != entry && img.isExecutableVA(to) && startsFunction(img, to);
        return !onUnix && !ranges_.empty() && !(rva & 15) && rva && rva < img.imageSize() && to != entry && img.imageData()[rva - 1] == 0xCC && !ownerOf(static_cast<u32>(rva)) && img.isCodeSection(to);
    };

    const auto goesOn = [&](u32 rva) {
        const VA next = base + rva + 1;
        if (next >= secTo || img.imageData()[rva + 1] == 0xCC || known_.has(next) || (onUnix && begins(next)) || (!ranges_.empty() && ownerOf(rva) != ownerOf(rva + 1))) return false;
        Instruction in;
        ZydisDecodedInstruction d;
        ZydisDecodedOperand ops[ZYDIS_MAX_OPERAND_COUNT];
        return dis.decode(next, img.imageData() + rva + 1, static_cast<size_t>(secTo - next), in, d, ops) && !impossible(d, ops, x64, user);
    };

    const auto runsOut = [&](const Instruction& call) {
        VA next = call.fallthrough();
        if (next & 15 && next + 15 < secTo) {
            Instruction pad;
            while (next & 15 && dis.decode(next, img.ptrFromVA(next), 15, pad) && pad.mnemonic == ZYDIS_MNEMONIC_NOP) next = pad.fallthrough();
            return !(next & 15) && known_.has(next);
        }
        return !(next & 15) && next < secTo && (known_.has(next) || startsFunction(img, next)) && stackCheck(img, call.target);
    };

    const auto meetsNext = [&](const Instruction& call) {
        if (narrow || onUnix || ranges_.empty()) return false;
        const u32 rva = static_cast<u32>(call.address - base);
        const auto next = std::upper_bound(ranges_.begin(), ranges_.end(), rva, [](u32 v, const Range& r) { return v < r.begin; });
        if (next == ranges_.begin() || next == ranges_.end() || next->owner != next->begin || rva >= std::prev(next)->end) return false;
        const VA to = base + next->begin;
        VA at = call.fallthrough();
        Instruction pad;
        while (at < to && dis.decode(at, img.ptrFromVA(at), static_cast<size_t>(to - at), pad) && pad.mnemonic == ZYDIS_MNEMONIC_NOP) at += pad.length;
        return at == to;
    };

    const auto leaves = [&](u32 jump) {
        const VA to = w.insns[jump].target;
        if (to == entry || !img.isExecutableVA(to) || !followsPadding(img, to)) return false;
        const auto moves = [&](const Instruction& in, bool up) {
            const u8* const b = in.bytes;
            if (up) return in.mnemonic == ZYDIS_MNEMONIC_POP || in.mnemonic == ZYDIS_MNEMONIC_LEAVE || (in.mnemonic == ZYDIS_MNEMONIC_ADD && (b[0] == 0x83 || b[0] == 0x81) && b[1] == 0xC4);
            return in.mnemonic == ZYDIS_MNEMONIC_PUSH || in.mnemonic == ZYDIS_MNEMONIC_ENTER || (in.mnemonic == ZYDIS_MNEMONIC_SUB && (b[0] == 0x83 || b[0] == 0x81) && b[1] == 0xEC);
        };
        for (u32 k = jump; k && k + 8 > jump && w.insns[k - 1].fallthrough() == w.insns[k].address && !w.insns[k - 1].isCall() && !moves(w.insns[k - 1], false); --k) if (moves(w.insns[k - 1], true)) return true;
        return std::none_of(w.insns.begin(), w.insns.begin() + jump, [&](const Instruction& in) { return moves(in, false); });
    };

    const auto quiet = [&](const Instruction& jump, bool taken) {
        VA at = jump.fallthrough();
        if (!taken || jump.target <= at || jump.target - at > 16) return false;
        Instruction in;
        ZydisDecodedInstruction d;
        ZydisDecodedOperand ops[ZYDIS_MAX_OPERAND_COUNT];
        while (at < jump.target) {
            if (!dis.decode(at, img.ptrFromVA(at), static_cast<size_t>(secTo - at), in, d, ops)) return true;
            if (in.isCall() || in.flow == FlowKind::Return || in.flow == FlowKind::Interrupt || in.isUncondJump()) return false;
            for (int i = 0; i < d.operand_count_visible; ++i) {
                if (ops[i].type != ZYDIS_OPERAND_TYPE_MEMORY || !(ops[i].actions & ZYDIS_OPERAND_ACTION_MASK_WRITE)) continue;
                const auto to = memTarget(img, at, d, ops[i]);
                const int  n = numberOf(ops[i].mem.base);
                if ((to && img.vaInImage(*to)) || n == 4 || n == 5) return false;
            }
            at = in.fallthrough();
        }
        return true;
    };

    const auto walk = [&] { for (VA carry = 0; w.head < w.work.size();) {
        walking = false;
        VA va = wide ? w.work[w.head++] : w.work.back();
        const FrameTracker::State at = wide ? w.states[w.head - 1] : w.states.back();
        if (!wide) { w.work.pop_back(); w.states.pop_back(); }
        if (va != carry) w.constants.reset();
        carry = 0;
        const u32 runFirst = static_cast<u32>(w.insns.size());
        const VA  runStart = va;
        u16 floats = 0;
        if (!img.pieces().empty()) {
            const auto& parts = img.pieces();
            const u32 rva = static_cast<u32>(va - base);
            const auto it = std::upper_bound(parts.begin(), parts.end(), std::pair<u32, u32>(rva, ~0u));
            if (it != parts.begin() && rva < std::prev(it)->second)
                if (const u32 from = std::prev(it)->first; std::find(w.pieces.begin(), w.pieces.end(), from) == w.pieces.end()) {
                    w.pieces.push_back(from);
                    const auto& pads = img.landingPads();
                    for (auto pad = std::lower_bound(pads.begin(), pads.end(), std::pair<u32, u32>(from, 0)); pad != pads.end() && pad->first == from; ++pad) {
                        w.leaders.push_back(base + pad->second);
                        reach(base + pad->second);
                    }
                }
        }

        frame.begin(at);
        walking = true;
        for (;;) {
            if (indexOf(va) != kNone) {
                if (w.insns.size() > runFirst) w.leaders.push_back(va);
                break;
            }
            if (w.insns.size() >= kMaxInsns) { fn.hasUnresolvedIndirect = fn.cut = true; break; }
            if (!enter(va)) break;
            const u32 rva = static_cast<u32>(va - base);

            const u32 self = static_cast<u32>(w.insns.size());
            Instruction& insn = w.insns.emplace_back();
            const auto shape = w.decode(va, img.imageData() + rva, static_cast<size_t>(secTo - va), insn, kind);
            if (const bool over = shape && crosses(rva, insn.length); !shape || over) {
                w.insns.pop_back();
                if (!over && newer(img.imageData() + rva, static_cast<size_t>(secTo - va), x64)) break;
                w.odd = true;
                if (self > runFirst) w.tags.back().ends |= Worker::kBroken; else w.lost.push_back(va);
                break;
            }

            if (insn.mnemonic == ZYDIS_MNEMONIC_INT3 && insn.length == 1 && (self == runFirst || !w.insns[self - 1].isCall()) && goesOn(rva)) insn.flow = FlowKind::Normal;

            const Lean& zi = *shape.d;
            const LeanOperand* const zops = shape.operands;
            const Worker::Known& known = *shape.extra;
            Worker::Tag& tag = w.tags.emplace_back();
            tag.fx = known.fx;
            if (!x64) {
                if (insn.mnemonic == ZYDIS_MNEMONIC_PUSH && !(!x64 && va == entry && passesOn(img, va))) tag.fx.rd = 0;
                if (insn.isReturn() && zi.operand_count_visible == 1)
                    fn.retPop = static_cast<u16>(zops[0].imm.value.u);
            }
            if (onUnix && insn.isUncondJump() && !insn.hasTarget)
                if (const Image::Stub* s = img.stubAt(va); s && s->inner) { insn.target = base + s->inner; insn.hasTarget = true; }
            u8 rax = known.rax;
            VA slot = 0;
            if (insn.isCall() || insn.isUncondJump()) {
                if (!insn.hasTarget) if (const auto t = memTarget(img, va, zi, zops[0])) slot = *t;
                rax = static_cast<u8>((rax & ~kWhat) | (insn.hasTarget ? kCallee : slot && prog_.importReturn(slot) ? kClears : kSets));
                if (insn.isUncondJump() && !insn.hasTarget) fn.slot = slot;
                if (slot) tag.named = namedArgs(img, w.abi, prog_.importName(slot));
            }
            const bool grows = insn.isCall() && insn.hasTarget && stackProbe(img, insn.target), probe = !x64 && grows;
            if (grows) { rax = kClears; tag.ends |= Worker::kProbe; }
            if (const int r = !x64 && onUnix && insn.isCall() && insn.hasTarget ? img.pcThunk(insn.target) : -1; r >= 0) {
                rax = r ? kKeeps : kSets;
                tag.fx.wr |= w.abi.bit(r);
                tag.ends |= Worker::kProbe;
            }
            if (known.flags & Worker::Known::kProbes && self > runFirst && w.insns[self - 1].isCall() && w.insns[self - 1].hasTarget) {
                w.tags[self - 1].rax = kClears;
                w.tags[self - 1].ends |= Worker::kProbe;
                rax = kKeeps;
            }
            if ((rax & kWhat) == kClears && insn.mnemonic == ZYDIS_MNEMONIC_POP)
                for (u32 k = self, deep = 0; k-- > runFirst && self - k < 12;) {
                    const auto m = w.insns[k].mnemonic;
                    if (m == ZYDIS_MNEMONIC_POP) { ++deep; continue; }
                    if (m == ZYDIS_MNEMONIC_PUSH && deep) { --deep; continue; }
                    if (m == ZYDIS_MNEMONIC_PUSH && (k + 1 == self || w.insns[k].bytes[0] == 0x6A || w.insns[k].bytes[0] == 0x68)) rax = static_cast<u8>((rax & ~kWhat) | kSets);
                    if (m == ZYDIS_MNEMONIC_PUSH || w.insns[k].isCall() || m == ZYDIS_MNEMONIC_LEAVE) break;
                }
            tag.rax = rax;
            const bool stray = (insn.isCondJump() || insn.isUncondJump()) && strays(rva, insn, zi);
            if (stray || known.flags & Worker::Known::kImpossible) { tag.ends |= Worker::kImpossible; w.odd = true; }
            if (x64 && w.abi.sysv) {
                if (insn.isCall() || insn.isUncondJump()) {
                    if (floats) { tag.named |= floats; tag.ends |= Worker::kFloats; }
                    floats = 0;
                } else if (known.written & 1) {
                    const u64 n = insn.mnemonic == ZYDIS_MNEMONIC_MOV && zops[0].type == ZYDIS_OPERAND_TYPE_REGISTER && zops[1].type == ZYDIS_OPERAND_TYPE_IMMEDIATE ? zops[1].imm.value.u : 0;
                    floats = n && n <= 8 ? static_cast<u16>(((1u << n) - 1) << 8) : 0;
                }
            }
            if (!anchors_.empty()) {
                if (insn.mnemonic == ZYDIS_MNEMONIC_PUSH || (insn.mnemonic == ZYDIS_MNEMONIC_MOV && (insn.bytes[0] == 0xC7 || insn.bytes[0] == 0xB8))) {
                    if (const auto it = anchors_.find(rva); it != anchors_.end()) {
                        guarded = true;
                        for (const Guard& g : anchored_[it->second].tries) {
                            for (const u32 to : {g.handler, g.filter}) {
                                if (to < 2) continue;
                                w.leaders.push_back(base + to);
                                reach(base + to);
                            }
                        }
                    }
                }
                if (guarded && insn.bytes[0] == 0xB8 && insn.length == 5 && !anchors_.count(rva))
                    if (const auto to = img.absToVA(static_cast<u32>(rva) + 1, *reinterpret_cast<const u32*>(insn.bytes + 1), 4); to && img.sectionForVA(*to) == sec && !other(*to) && *to - entry < 0x40000) {
                        w.leaders.push_back(*to);
                        reach(*to);
                    }
            }
            if (known.flags & Worker::Known::kLoads) w.loaded.push_back({numberOf(zops[0].reg.value), insn.fallthrough() + static_cast<u64>(zops[1].mem.disp.value)});
            w.seen.add(rva, self);
            if (probe) frame.probe(); else if (frame.cares(known.frame)) frame.insn(zi, zops);
            if (!x64 && frame.settling() && insn.isCall() && insn.hasTarget)
                if (const auto e = frameEffect(img, &w.insns[runFirst], &w.insns[self])) frame.apply(*e);
            fn.clobbers |= known.written & w.abi.scratch;
            if (x64) {
                if (u32 read = known.read & w.abi.kept(); read & ~wrote) {
                    const bool stored = zops[0].type == ZYDIS_OPERAND_TYPE_MEMORY && zi.operand_count_visible == 2 && zops[1].type == ZYDIS_OPERAND_TYPE_REGISTER && zops[1].size >= 64;
                    if (insn.mnemonic == ZYDIS_MNEMONIC_PUSH || stored) {
                        const LeanOperand& kept = zops[stored ? 1 : 0];
                        const int n = kept.type == ZYDIS_OPERAND_TYPE_REGISTER ? numberOf(kept.reg.value) : -1;
                        if (n >= 0 && !(wrote >> n & 1)) { saved |= 1u << n; read &= ~(1u << n); }
                    }
                    else if (insn.mnemonic == ZYDIS_MNEMONIC_MOV && zops[0].type == ZYDIS_OPERAND_TYPE_REGISTER && zops[1].type == ZYDIS_OPERAND_TYPE_REGISTER && zops[1].size == 64) {
                        const int n = numberOf(zops[1].reg.value);
                        if (n >= 0 && read >> n & 1 && !(wrote >> n & 1)) { lent[n] = static_cast<i8>(numberOf(zops[0].reg.value)); lends = true; read &= ~(1u << n); }
                    }
                    early |= read & ~wrote;
                }
                if (lends && known.flags & Worker::Known::kMoves)
                    if (const int n = numberOf(zops[0].reg.value); n >= 0 && n < 16 && lent[n] >= 0 && lent[n] == numberOf(zops[1].reg.value)) saved |= 1u << n;
                wrote |= known.written;
            }
            if (insn.endsBlock()) frame.endRun(insn.isReturn());
            const auto xref = [&](VA to, XrefKind k) {
                if (img.vaInImage(to)) w.xrefs.push_back({static_cast<u32>(to - base), rva, k});
            };
            bool address = false;
            if (known.flags & Worker::Known::kRefers) forEachDataRef(img, va, zi, zops, [&](VA to, u8 access) {
                address |= (access & kAccAddr) != 0;
                w.data.push_back({static_cast<u32>(to - base), static_cast<u8>(access & ~kAccWrite)});
                xref(to, access & kAccAddr ? XrefKind::Offset : access & kAccWrite ? XrefKind::Write : XrefKind::Read);
            });

            switch (insn.flow) {
                case FlowKind::Call:
                    if (insn.hasTarget) {
                        w.calls.push_back(insn.target);
                        xref(insn.target, XrefKind::Call);
                    } else if (insn.targetIndirect) {
                        fn.hasUnresolvedIndirect = true;
                    }
                    if (insn.hasTarget ? dead_.has(insn.target) || (!settled_ && insn.fallthrough() < secTo && img.imageData()[rva + insn.length] == 0xCC) : slot && (deadSlots_.count(slot) || (endSlots_.count(slot) && endsItself(w.insns.data(), self, dis)))) { tag.ends |= Worker::kEnds; break; }
                    if (narrow && insn.hasTarget && runsOut(insn)) { tag.ends |= Worker::kEnds; break; }
                    if (meetsNext(insn)) { tag.ends |= Worker::kEnds; break; }
                    pc |= onUnix && !x64 && insn.hasTarget && (insn.target == insn.fallthrough() || img.pcThunk(insn.target) >= 0);
                    if (onUnix) {
                        const VA to = insn.hasTarget ? insn.target : slot;
                        if ((to && prog_.namedNoReturn(to)) || begins(insn.fallthrough())) { tag.ends |= Worker::kEnds; break; }
                    }
                    if (leaver_) {
                        const u8* t = insn.hasTarget && img.vaInImage(insn.target, 6) ? img.ptrFromVA(insn.target) : nullptr;
                        if (t && t[0] == 0xFF && t[1] == 0x25) { i32 by; std::memcpy(&by, t + 2, 4); slot = insn.target + 6 + static_cast<i64>(by); }
                        if (slot == leaver_ && !w.loaded.empty() && w.loaded.back().reg == 2 && img.sectionForVA(w.loaded.back().value) == sec && !other(w.loaded.back().value)) {
                            w.leaders.push_back(w.loaded.back().value);
                            reach(w.loaded.back().value);
                        }
                    }
                    w.constants.reset();
                    va = insn.fallthrough();
                    continue;

                case FlowKind::CondJump:
                    if (!insn.hasTarget) fn.hasUnresolvedIndirect = true;
                    else if (const auto fake = w.fakes.empty() ? w.fakes.end() : w.fakes.find(rva); fake != w.fakes.end()) insn.way = fake->second;
                    else if (const auto sure = w.constants.jump(zi); sure && (!sure->stepping || quiet(insn, sure->taken))) {
                        insn.way = (sure->taken ? Instruction::kAlways : Instruction::kNever) | Instruction::kFake;
                        w.guesses.push_back({self, std::min(sure->since, self), false, sure->stepping});
                    }
                    if (insn.hasTarget && !insn.skipsTarget() && !stray) {
                        if (narrow && !other(insn.target) && elsewhere(insn.target)) {
                            xref(insn.target, XrefKind::Branch);
                            w.calls.push_back(insn.target);
                        } else follow(insn, true);
                    }
                    if (!insn.skipsNext()) { follow(insn, false); carry = insn.fallthrough(); }
                    break;

                case FlowKind::Jump:
                    if (stray) break;
                    if (insn.hasTarget) {
                        xref(insn.target, XrefKind::Jump);
                        if (other(insn.target) || elsewhere(insn.target) || (narrow && ((va == entry && insn.length == 5 && insn.target != entry) || leaves(self)))) {
                            if (x64 && frame.level()) w.tails.push_back({entry, insn.target});
                            w.calls.push_back(insn.target);
                        } else {
                            w.leaders.push_back(insn.target);
                            reach(insn.target);
                        }
                    } else {
                        RawInsn jmp{va, {}, {}};
                        ZydisDecodedOperand all[ZYDIS_MAX_OPERAND_COUNT];
                        dis.reDecode(insn, jmp.d, all);
                        std::copy(all, all + 4, jmp.ops);
                        w.back.clear();
                        for (u32 end = rva; w.back.size() < 40;) {
                            u32 at = kNone;
                            for (u32 d = 1; d <= ZYDIS_MAX_INSTRUCTION_LENGTH && d <= end && at == kNone; ++d)
                                if (at = w.seen.find(end - d); at != kNone && w.insns[at].length != d) break;
                            if (at == kNone || w.insns[at].address + w.insns[at].length != base + end) break;
                            RawInsn& r = w.back.emplace_back(RawInsn{w.insns[at].address, {}, {}});
                            ZydisDecodedOperand tmp[ZYDIS_MAX_OPERAND_COUNT];
                            if (!dis.reDecode(w.insns[at], r.d, tmp)) { w.back.pop_back(); break; }
                            std::copy(tmp, tmp + 4, r.ops);
                            end = static_cast<u32>(r.va - base);
                        }
                        SwitchTable sw;
                        VA open = 0, from = 0;
                        const auto limit = w.limits.empty() ? w.limits.end() : w.limits.find(rva);
                        const auto copies = [&](int a, int b) {
                            ZydisDecodedInstruction d;
                            ZydisDecodedOperand o[ZYDIS_MAX_OPERAND_COUNT];
                            for (const Instruction& in : w.insns) {
                                if ((in.mnemonic != ZYDIS_MNEMONIC_MOV && in.mnemonic != ZYDIS_MNEMONIC_MOVSXD) || in.length > 3 || !dis.reDecode(in, d, o)) continue;
                                if (o[0].type != ZYDIS_OPERAND_TYPE_REGISTER || o[1].type != ZYDIS_OPERAND_TYPE_REGISTER || o[1].size < 32) continue;
                                const int x = numberOf(o[0].reg.value), y = numberOf(o[1].reg.value);
                                if ((x == a && y == b) || (x == b && y == a)) return true;
                            }
                            return false;
                        };
                        if (matchSwitch(img, *sec, jmp, copies, w.back, w.loaded, limit == w.limits.end() ? ~0u : limit->second, sw, open, from)) {
                            w.starts.push_back(static_cast<u32>(from - base));
                            if (open) w.tables.push_back({rva, static_cast<u32>(open - base), static_cast<u32>(sw.cases.size())});
                            for (auto& [i, to] : sw.cases) {
                                w.leaders.push_back(to);
                                reach(to);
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
                    w.constants.step(known.step, zi, zops, self, known.written, address);
                    va = insn.fallthrough();
                    continue;
            }
            break;
        }
        if (const u32 n = static_cast<u32>(w.insns.size()) - runFirst) w.runs.push_back({static_cast<u32>(runStart - base), runFirst, n});
    } walking = false; };

    const auto settle = [&] {
        for (bool more = !w.guesses.empty(); more;) {
            more = false;
            w.targets.assign(w.leaders.begin(), w.leaders.end());
            std::sort(w.targets.begin(), w.targets.end());
            for (Worker::Guess& g : w.guesses) {
                if (g.open) continue;
                Instruction& in = w.insns[g.at];
                const auto to = std::upper_bound(w.targets.begin(), w.targets.end(), w.insns[g.since].address);
                if ((to == w.targets.end() || *to > in.address) && (strict || !g.stepping)) continue;
                const bool target = in.neverJumps(), missing = in.way & Instruction::kFake;
                in.way = 0;
                g.open = more = true;
                if (missing) follow(in, target);
            }
            if (more) walk();
        }
        std::sort(w.runs.begin(), w.runs.end(), [](const Worker::Run& a, const Worker::Run& b) { return a.rva < b.rva; });
        apart = true;
        for (size_t i = 0; i + 1 < w.runs.size() && apart; ++i) apart = w.insns[w.runs[i].first + w.runs[i].count - 1].address - base < w.runs[i + 1].rva;
        for (size_t i = 0; i + 1 < w.runs.size() && apart; ++i) apart = w.insns[w.runs[i].first + w.runs[i].count - 1].fallthrough() - base <= w.runs[i + 1].rva;
    };

    const auto findFakes = [&] {
        const auto known = [&](u32 k) { return (w.insns[k].way & (Instruction::kAlways | Instruction::kNever)) != 0; };
        const auto sides = [&](u32 k, auto&& side) {
            const Instruction& in = w.insns[k];
            if (in.isCondJump()) {
                if (!in.neverJumps()) side(in.hasTarget ? in.target : 0);
                if (!in.alwaysJumps()) side(in.fallthrough());
            } else if (in.isUncondJump()) side(in.hasTarget ? in.target : 0);
            else side(in.flow == FlowKind::Normal ? in.fallthrough() : 0);
        };
        std::sort(w.lost.begin(), w.lost.end());
        w.byFirst.assign(w.runs.begin(), w.runs.end());
        std::sort(w.byFirst.begin(), w.byFirst.end(), [](const Worker::Run& a, const Worker::Run& b) { return a.first < b.first; });
        w.doom.assign(w.insns.size(), 0);
        w.marked.clear();
        w.arrivals.clear();
        const auto dead = [&](VA va) {
            const u32 k = va ? indexOf(va) : kNone;
            return k != kNone ? w.doom[k] != 0 : va && std::binary_search(w.lost.begin(), w.lost.end(), va);
        };
        const auto mark = [&](u32 k) {
            const u32 first = std::prev(std::upper_bound(w.byFirst.begin(), w.byFirst.end(), k, [](u32 v, const Worker::Run& r) { return v < r.first; }))->first;
            for (; !w.doom[k]; --k) {
                w.doom[k] = 1;
                w.marked.push_back(k);
                if (k == first || w.insns[k - 1].isCall()) break;
            }
        };
        const auto weigh = [&](u32 k) {
            if (w.doom[k] || w.insns[k].isCall()) return;
            bool all = true;
            sides(k, [&](VA to) { all = all && dead(to); });
            if (all) mark(k);
        };
        for (const Worker::Run& r : w.byFirst)
            sides(r.first + r.count - 1, [&](VA to) { if (const u32 k = to ? indexOf(to) : kNone; k != kNone) w.arrivals.push_back({r.first + r.count - 1, k}); });
        std::sort(w.arrivals.begin(), w.arrivals.end(), [](const Worker::Edge& a, const Worker::Edge& b) { return a.to != b.to ? a.to < b.to : a.from < b.from; });
        for (u32 k = 0; k < w.insns.size(); ++k)
            if ((w.tags[k].ends & Worker::kImpossible) || ((w.tags[k].ends & Worker::kBroken) && !w.insns[k].isCall())) mark(k);
        if (!w.lost.empty()) for (const Worker::Run& r : w.byFirst) weigh(r.first + r.count - 1);
        while (!w.marked.empty()) {
            const u32 k = w.marked.back();
            w.marked.pop_back();
            for (auto it = std::lower_bound(w.arrivals.begin(), w.arrivals.end(), k, [](const Worker::Edge& e, u32 v) { return e.to < v; }); it != w.arrivals.end() && it->to == k; ++it) weigh(it->from);
        }
        if (dead(entry)) return false;

        const auto clash = [&](VA next, VA target) {
            if (apart || target <= next || target - next > 64) return false;
            if (target == next + 1 && *img.ptrFromVA(next) == 0xF0) return false;
            while (next < target) {
                const u32 k = indexOf(next);
                if (k == kNone) return false;
                next = w.insns[k].fallthrough();
                if (next < target && w.insns[k].endsBlock()) return false;
            }
            return next > target;
        };
        w.visit.assign(apart ? 0 : w.insns.size(), 0);
        w.visits = 0;
        const auto flood = [&](VA from, u32 jump, u32 most, u32 mark, auto&& inside, auto&& stop) {
            const auto push = [&](VA va) {
                const u32 k = va ? indexOf(va) : kNone;
                if (k == kNone || w.visit[k] == mark || w.visit[k] == mark - 1) return false;
                w.visit[k] = mark;
                w.front.push_back(k);
                return stop(k);
            };
            w.front.clear();
            if (push(from)) return true;
            for (size_t i = 0; i < w.front.size() && w.front.size() < most; ++i) {
                const u32 k = w.front[i];
                const Instruction& in = w.insns[k];
                if (!inside(in.address)) continue;
                if (in.isCondJump()) {
                    if (in.hasTarget && !in.neverJumps() && push(in.target)) return true;
                    if (k != jump && !in.alwaysJumps() && push(in.fallthrough())) return true;
                } else if (in.isUncondJump()) {
                    if (in.hasTarget && push(in.target)) return true;
                } else if ((in.flow == FlowKind::Normal || in.isCall()) && push(in.fallthrough())) return true;
            }
            return false;
        };
        const auto looped = [&](u32 jump, VA next, VA target) {
            const u32 first = std::prev(std::upper_bound(w.byFirst.begin(), w.byFirst.end(), jump, [](u32 v, const Worker::Run& r) { return v < r.first; }))->first;
            for (VA at = next; at < target;) {
                const u32 k = indexOf(at);
                if (k == kNone) return false;
                const Instruction& in = w.insns[k];
                if (in.isCondJump() && in.hasTarget && in.target >= w.insns[first].address && in.target <= w.insns[jump].address) return true;
                if (in.endsBlock() && !in.isCondJump()) return false;
                at = in.fallthrough();
            }
            return false;
        };
        const auto rare = [&](const Instruction& in) {
            return in.mnemonic == ZYDIS_MNEMONIC_JCXZ || in.mnemonic == ZYDIS_MNEMONIC_JECXZ || in.mnemonic == ZYDIS_MNEMONIC_JRCXZ ||
                   in.mnemonic == ZYDIS_MNEMONIC_LOOP || in.mnemonic == ZYDIS_MNEMONIC_LOOPE || in.mnemonic == ZYDIS_MNEMONIC_LOOPNE;
        };
        const auto owned = [&](u32 i, u32 jump) {
            const VA at = w.insns[i].address;
            for (u32 d = 2; d <= 40 && d <= at - base; ++d) {
                const u32 k = indexOf(at - d);
                if (k == kNone || k == jump) continue;
                const Instruction& in = w.insns[k];
                if (in.isCondJump() && in.hasTarget && !rare(in) && in.fallthrough() <= at && in.target > in.fallthrough() && in.target - in.fallthrough() <= 16 && at < in.target + 16) return true;
            }
            return false;
        };
        const auto tangled = [&](u32 jump, VA next, VA target) {
            if (apart || target <= next || target - next > 16 || (target == next + 1 && *img.ptrFromVA(next) == 0xF0) || looped(jump, next, target)) return false;
            const u32 real = w.visits += 2;
            flood(target, jump, 400, real, [](VA) { return true; }, [](u32) { return false; });
            const u32 junk = ++w.visits;
            return flood(next, jump, 200, junk, [&](VA va) { return va >= next && va < target; }, [&](u32 k) {
                const Instruction& in = w.insns[k];
                if (in.address + 256 < target || in.address > target + 256) return false;
                const bool outside = in.address < next || in.address >= target;
                const auto isReal = [&](VA va) { const u32 i = indexOf(va); return i != kNone && w.visit[i] == real && !(outside && (owned(i, jump) || owned(k, jump))) ? i : kNone; };
                for (u32 d = 1; d < in.length; ++d) if (isReal(in.address + d) != kNone) return true;
                for (u32 d = 1; d < ZYDIS_MAX_INSTRUCTION_LENGTH && d <= in.address - base; ++d)
                    if (const u32 i = isReal(in.address - d); i != kNone && w.insns[i].length > d) return true;
                return false;
            });
        };
        const size_t before = w.fakes.size();
        bool sure = false;
        for (const bool hints : {false, true}) {
            if (w.fakes.size() != before) break;
            for (const Worker::Run& r : w.byFirst) {
                const u32 k = r.first + r.count - 1;
                const Instruction& in = w.insns[k];
                if (!in.isCondJump() || !in.hasTarget || (in.way & Instruction::kFake)) continue;
                const bool noTarget = dead(in.target), noNext = dead(in.fallthrough());
                const bool crossed = hints ? !noNext && !in.alwaysJumps() && tangled(k, in.fallthrough(), in.target) : !rare(in) && clash(in.fallthrough(), in.target);
                const u32  rva = static_cast<u32>(in.address - base);
                if (known(k)) { if (crossed || (in.neverJumps() ? noTarget : noNext)) { w.fakes[rva] = in.way | Instruction::kFake; sure = true; } }
                else if (noTarget != noNext) w.fakes[rva] = (noTarget ? Instruction::kNever : Instruction::kAlways) | Instruction::kFake;
                else if (crossed && !noNext) w.fakes[rva] = Instruction::kAlways | Instruction::kFake;
            }
        }
        strict |= sure;
        return w.fakes.size() != before;
    };

    const auto cutTables = [&] {
        bool any = false;
        for (const Worker::Table& t : w.tables) {
            u32 n = t.count;
            for (const u32 r : w.starts) if (r > t.rva && r < t.rva + 4ull * n && !(r - t.rva & 3)) n = (r - t.rva) / 4;
            for (size_t i = dataFrom; i < w.data.size(); ++i)
                if (const u32 r = w.data[i].rva; r > t.rva && r < t.rva + 4ull * n && !(r - t.rva & 3)) n = (r - t.rva) / 4;
            const u32 owner = w.odd || !apart ? ownerOf(t.jmp) : 0;
            for (const auto& s : fn.switches) {
                if (!owner || s.jmp != base + t.jmp) continue;
                const auto home = [&](u32 i) { return ownerOf(static_cast<u32>(s.cases[i].second - base)); };
                const u32 first = home(0);
                for (u32 i = 1; i < n; ++i) if (const u32 o = home(i); o != owner && o != first) n = i;
            }
            if (n < t.count) { w.limits[t.jmp] = n; any = true; }
        }
        return any;
    };

    if (!w.fakes.empty()) w.fakes.clear();
    if (!w.limits.empty()) w.limits.clear();
    start();
    walk();
    settle();
    for (int round = 0; round < 64; ++round) {
        const bool tables = !w.tables.empty() && cutTables(), fakes = !tables && (w.odd || !apart) && findFakes();
        if (tables || fakes || (fn.cut && !wide)) {
            wide |= fn.cut;
        } else if (const auto missing = [&](const Worker::Guess& g) { return !g.open && (w.insns[g.at].way & Instruction::kFake); };
                   !strict && std::any_of(w.guesses.begin(), w.guesses.end(), missing)) {
            for (const Worker::Guess& g : w.guesses) {
                if (!missing(g)) continue;
                Instruction& in = w.insns[g.at];
                in.way &= ~Instruction::kFake;
                follow(in, in.neverJumps());
            }
            walk();
            settle();
            continue;
        } else break;
        start();
        walk();
        settle();
    }

    if (w.insns.empty() || indexOf(entry) == kNone) return item;
    fn.stackArgs = static_cast<u8>(frame.args);
    fn.savedMask = saved;
    fn.outMask = wrote & w.abi.kept() & ~saved;
    for (int r = 0; r < 16; ++r) if (lent[r] >= 0) early |= 1u << r;
    fn.inMask = early & ~saved;
    w.inSection[static_cast<size_t>(img.sectionForVA(entry) - img.sections().data())] = 1;

    const u32 n = static_cast<u32>(w.insns.size());
    w.pos.resize(n);
    w.sorted.resize(n);
    const std::span<Instruction> insns = w.keep.take<Instruction>(n);
    for (size_t i = 0; i < w.runs.size(); ++i) {
        const Worker::Run& r = w.runs[i];
        const Instruction& last = w.insns[r.first + r.count - 1];
        const u32 end = static_cast<u32>(last.address - base) + last.length;
        prog_.markCode(r.rva, end);
        if (!(end & 15)) w.ends.push_back(end);
    }
    if (apart) {
        u32 at = 0;
        for (const Worker::Run& r : w.runs) {
            std::uninitialized_copy_n(w.insns.begin() + r.first, r.count, insns.begin() + at);
            std::copy_n(w.tags.begin() + r.first, r.count, w.sorted.begin() + at);
            for (u32 k = 0; k < r.count; ++k) w.pos[r.first + k] = at + k;
            at += r.count;
        }
    } else {
        w.order.resize(n);
        for (u32 i = 0; i < n; ++i) w.order[i] = (w.insns[i].address - base) << 32 | i;
        std::sort(w.order.begin(), w.order.end());
        for (u32 i = 0; i < n; ++i) {
            const u32 from = static_cast<u32>(w.order[i]);
            std::construct_at(&insns[i], w.insns[from]);
            w.sorted[i] = w.tags[from];
            w.pos[from] = i;
        }
    }
    fn.insns = insns;
    fn.end = insns.back().address + insns.back().length;
    const std::vector<Worker::Tag>& tags = w.sorted;

    w.leads.assign(n, 0);
    for (VA v : w.leaders) if (const u32 i = indexOf(v); i != kNone) w.leads[w.pos[i]] = 1;
    const auto leads = [&](u32 i) { if (!w.leads[i]) w.leads[i] = 2; };
    for (VA v : w.nexts) if (const u32 i = indexOf(v); i != kNone) leads(w.pos[i]);
    if (!apart)
        for (u32 k = 0; k < n; ++k) {
            const VA next = insns[k].fallthrough();
            const bool over = k + 1 < n && next > insns[k + 1].address;
            if (over) leads(k + 1);
            if (over || insns[k].endsBlock()) if (const u32 i = indexOf(next); i != kNone) leads(w.pos[i]);
        }

    w.blocks.clear();
    w.startOf.assign(n, kNone);
    const auto finalize = [&](BasicBlock& b, u32 last) {
        b.insnCount = last - b.firstInsn + 1;
        b.end  = insns[last].address + insns[last].length;
        b.term = tags[last].ends & Worker::kEnds ? FlowKind::Interrupt : insns[last].flow;
    };
    bool inside = false;
    for (u32 i = 0; i < n; ++i) {
        if (!inside || w.leads[i]) {
            if (inside) finalize(w.blocks.back(), i - 1);
            w.startOf[i] = static_cast<u32>(w.blocks.size());
            BasicBlock& b = w.blocks.emplace_back();
            b.start = insns[i].address;
            b.firstInsn = i;
            b.label = w.leads[i] == 1 && b.start != entry;
            inside = true;
        }
        if (insns[i].endsBlock()) {
            finalize(w.blocks.back(), i);
            inside = false;
        }
    }
    if (inside) finalize(w.blocks.back(), n - 1);

    const u32 count = static_cast<u32>(w.blocks.size());
    const auto blockAt = [&](VA va) {
        const u32 i = indexOf(va);
        return i == kNone ? kNone : w.startOf[w.pos[i]];
    };
    w.edges.clear();
    w.succAt.resize(count + 1);
    w.predAt.assign(count + 1, 0);
    w.stamp.assign(count, 0);
    w.stamps = 0;
    for (u32 i = 0; i < count; ++i) {
        w.succAt[i] = static_cast<u32>(w.edges.size());
        const BasicBlock&  b = w.blocks[i];
        const Instruction& last = insns[b.firstInsn + b.insnCount - 1];
        const auto addEdge = [&](u32 to) { if (to != kNone) { w.edges.push_back({i, to}); ++w.predAt[to + 1]; } };
        switch (b.term) {
            case FlowKind::Jump:
                if (last.hasTarget) addEdge(blockAt(last.target));
                else if (const SwitchTable* sw = fn.switchAt(last.address)) {
                    ++w.stamps;
                    for (auto& [k, va] : sw->cases)
                        if (const u32 to = blockAt(va); to != kNone && std::exchange(w.stamp[to], w.stamps) != w.stamps) addEdge(to);
                }
                break;
            case FlowKind::CondJump:
                if (last.hasTarget && !last.skipsTarget()) addEdge(blockAt(last.target));
                if (!last.skipsNext()) addEdge(blockAt(b.end));
                break;
            case FlowKind::Return:
            case FlowKind::Interrupt:
            case FlowKind::Invalid:
                break;
            default:
                addEdge(blockAt(b.end));
                break;
        }
    }
    w.succAt[count] = static_cast<u32>(w.edges.size());
    for (u32 i = 0; i < count; ++i) w.predAt[i + 1] += w.predAt[i];
    w.preds.resize(w.edges.size());
    {
        const std::span<VA> to = w.keep.take<VA>(w.edges.size()), from = w.keep.take<VA>(w.edges.size());
        w.next.assign(w.predAt.begin(), w.predAt.end());
        for (size_t k = 0; k < w.edges.size(); ++k) {
            const auto [a, b] = w.edges[k];
            const u32 at = w.next[b]++;
            w.preds[at] = a;
            std::construct_at(&to[k], w.blocks[b].start);
            std::construct_at(&from[at], w.blocks[a].start);
        }
        for (u32 i = 0; i < count; ++i) {
            w.blocks[i].succs = to.subspan(w.succAt[i], w.succAt[i + 1] - w.succAt[i]);
            w.blocks[i].preds = from.subspan(w.predAt[i], w.predAt[i + 1] - w.predAt[i]);
        }
    }
    const std::span<BasicBlock> blocks = w.keep.copy(w.blocks.data(), w.blocks.size());
    fn.blocks = blocks;

    w.directs.clear();
    w.directAt.resize(count + 1);
    for (u32 i = 0; i < count; ++i) {
        const BasicBlock& b = blocks[i];
        w.directAt[i] = static_cast<u32>(w.directs.size());
        for (u32 k = b.firstInsn; k < b.firstInsn + b.insnCount; ++k) {
            const Instruction& in = insns[k];
            if (!in.hasTarget || !(in.isCall() || in.isUncondJump())) continue;
            w.sites.push_back({k, static_cast<u32>(in.target - base)});
            if (in.isCall()) w.directs.push_back(k);
        }
    }
    w.directAt[count] = static_cast<u32>(w.directs.size());
    item.sitesCount = static_cast<u32>(w.sites.size()) - item.sites;
    item.low = static_cast<u32>(blocks.front().start - base);
    item.high = static_cast<u32>(fn.end - base);
    {
        const auto note = [&](VA to) { if (const u64 rva = to - base; !(rva >> 32)) w.goes.push_back(static_cast<u32>(rva)); };
        const auto once = [&](u32 from) {
            std::sort(w.goes.begin() + from, w.goes.end());
            w.goes.erase(std::unique(w.goes.begin() + from, w.goes.end()), w.goes.end());
            return static_cast<u32>(w.goes.size()) - from;
        };
        const auto ends = [&](u32 i, u32 k) { return blocks[i].term == FlowKind::Interrupt && k + 1 == blocks[i].firstInsn + blocks[i].insnCount; };
        const auto callsOf = [&](u32 i) { for (u32 at = w.directAt[i]; at < w.directAt[i + 1]; ++at) if (!ends(i, w.directs[at])) note(insns[w.directs[at]].target); };
        const auto tail = [&](u32 i) { const Instruction& last = insns[blocks[i].firstInsn + blocks[i].insnCount - 1]; return last.isUncondJump() && last.hasTarget && w.succAt[i] == w.succAt[i + 1] ? last.target : 0; };
        {
            const u32 first = blockAt(entry);
            u32 end = kNone, jump = kNone;
            w.from.assign(count, kNone);
            w.from[first] = first;
            w.open.assign(1, first);
            for (w.next.clear(); end == kNone && (!w.open.empty() || jump != kNone); w.open.swap(w.next), w.next.clear()) {
                if (jump != kNone) { end = jump; break; }
                while (!w.open.empty() && end == kNone) {
                    const u32 i = w.open.back();
                    w.open.pop_back();
                    const FlowKind term = blocks[i].term;
                    const bool last = w.succAt[i] == w.succAt[i + 1];
                    if (term == FlowKind::Return || (last && (term == FlowKind::Normal || term == FlowKind::Call))) end = i;
                    else if (tail(i)) jump = i;
                    for (u32 k = w.succAt[i]; k < w.succAt[i + 1]; ++k) {
                        const u32 to = w.edges[k].to;
                        if (w.from[to] != kNone) continue;
                        w.from[to] = i;
                        (w.directAt[to] == w.directAt[to + 1] ? w.open : w.next).push_back(to);
                    }
                }
            }
            if (fn.leads = end != kNone; fn.leads) {
                if (const VA to = tail(end)) note(to);
                for (u32 i = end;; i = w.from[i]) { callsOf(i); if (i == first) break; }
            }
            item.path = once(item.goes);
            fn.returns = fn.leads && !item.path;
        }
        for (u32 i = 0; i < count; ++i) callsOf(i);
        item.calls = once(item.goes + item.path);
        for (u32 i = 0; i < count; ++i)
            if (const VA to = tail(i)) note(to);
        item.jumps = once(item.goes + item.path + item.calls);
        for (u32 i = 0; i < count; ++i)
            if (const u32 at = w.directAt[i + 1]; at != w.directAt[i] && ends(i, w.directs[at - 1]) && img.vaInImage(blocks[i].end) && *img.ptrFromVA(blocks[i].end) == 0xCC) note(insns[w.directs[at - 1]].target);
        item.assumed = once(item.goes + item.path + item.calls + item.jumps);
    }
    const size_t passesFrom = w.passes.size();
    {
        w.untouched.assign(count, 0);
        w.queued.assign(count, 0);
        const u32 first = blockAt(entry);
        w.untouched[first] = w.abi.all() | w.abi.extras();
        w.open.assign(1, first);
        while (!w.open.empty()) {
            const u32 bi = w.open.back();
            w.open.pop_back();
            w.queued[bi] = 0;
            const BasicBlock& b = blocks[bi];
            u16 u = w.untouched[bi];
            for (u32 k = b.firstInsn; k < b.firstInsn + b.insnCount; ++k) {
                const Instruction& in = insns[k];
                fn.argMask |= tags[k].fx.rd & u;
                u &= ~tags[k].fx.wr;
                if (tags[k].ends & Worker::kProbe) continue;
                if (in.isCall() || (in.isUncondJump() && (!in.hasTarget || blockAt(in.target) == kNone))) {
                    const bool floats = tags[k].ends & Worker::kFloats;
                    if (floats) fn.argMask |= tags[k].named & u;
                    if (in.hasTarget) { if (u & w.abi.all() || (u && !in.isCall())) w.passes.push_back({entry, in.target, u}); }
                    else if (floats ? tags[k].named & 0xFF : tags[k].named) fn.argMask |= tags[k].named & u;
                    else fn.argPass |= u & w.abi.all();
                }
                if (in.isCall()) u = 0;
            }
            for (u32 k = w.succAt[bi]; k < w.succAt[bi + 1]; ++k) {
                const u32 si = w.edges[k].to;
                if ((w.untouched[si] | u) == w.untouched[si]) continue;
                w.untouched[si] |= u;
                if (!w.queued[si]) { w.queued[si] = 1; w.open.push_back(si); }
            }
        }
    }

    if (const u16 most = w.abi.handed())
        for (u32 i = 0; i < count; ++i) {
            if (w.directAt[i] == w.directAt[i + 1]) continue;
            const BasicBlock& b = blocks[i];
            u16 fresh = 0;
            VA from = 0;
            for (u32 k = w.directs[w.directAt[i]]; k < b.firstInsn + b.insnCount; ++k) {
                if (fresh) {
                    if (const u16 hit = tags[k].fx.rd & fresh) { w.handed.push_back({entry, from, hit}); fresh &= ~hit; }
                    fresh &= ~tags[k].fx.wr;
                }
                if (!insns[k].isCall()) continue;
                fresh = insns[k].hasTarget && !(tags[k].ends & Worker::kProbe) ? most : 0;
                from = insns[k].target;
            }
        }

    {
        w.reached.assign(count, 0);
        w.todo.clear();
        const auto found = [&](u8 how, VA callee) {
            const RaxWay way{callee, how};
            if (std::find(w.ways.begin() + item.ways, w.ways.end(), way) == w.ways.end()) w.ways.push_back(way);
        };
        const auto before = [&](u32 block, u32 end) {
            ++w.stamps;
            w.open.assign(1, block);
            for (bool first = true; !w.open.empty(); first = false) {
                const u32 i = w.open.back();
                const BasicBlock& b = blocks[i];
                w.open.pop_back();
                u8 what = kKeeps;
                for (u32 k = first ? end : b.firstInsn + b.insnCount; k-- > b.firstInsn && what == kKeeps;) what = tags[k].rax & kWhat;
                if (what == kSets || what == kCallee) return true;
                if (what == kKeeps)
                    for (u32 k = w.predAt[i]; k < w.predAt[i + 1]; ++k)
                        if (const u32 p = w.preds[k]; std::exchange(w.stamp[p], w.stamps) != w.stamps) w.open.push_back(p);
            }
            return false;
        };
        w.comesBack.clear();
        if (std::any_of(blocks.begin(), blocks.end(), [](const BasicBlock& b) { return b.term == FlowKind::Interrupt; })) {
            w.comesBack.assign(count, 0);
            w.open.clear();
            for (u32 i = 0; i < count; ++i) if (w.succAt[i] == w.succAt[i + 1] && blocks[i].term != FlowKind::Interrupt) { w.comesBack[i] = 1; w.open.push_back(i); }
            while (!w.open.empty()) {
                const u32 i = w.open.back();
                w.open.pop_back();
                for (u32 k = w.predAt[i]; k < w.predAt[i + 1]; ++k) if (const u32 p = w.preds[k]; !w.comesBack[p]) { w.comesBack[p] = 1; w.open.push_back(p); }
            }
        }
        const auto oneWay = [&](u32 block) {
            for (u32 k = w.succAt[block]; !w.comesBack.empty() && k < w.succAt[block + 1]; ++k) if (!w.comesBack[w.edges[k].to]) return true;
            return false;
        };
        const auto scan = [&](u32 block, u32 end, u8 how) {
            const BasicBlock& b = blocks[block];
            while (end-- > b.firstInsn) {
                const u8 rax = tags[end].rax, what = rax & kWhat;
                if (what == kClears) return found(RaxWay::kNothing, 0);
                if (what == kCallee) return found(how | (before(block, end) ? RaxWay::kBehind : 0), insns[end].target);
                if (what == kSets) return found(rax & kZero ? 0 : how & ~RaxWay::kStored, 0);
                if ((rax & kReads) && !((rax & kTests) && oneWay(block))) how |= rax & kTests ? RaxWay::kTested : RaxWay::kRead;
                if (rax & kWrites) how |= RaxWay::kStored;
            }
            if (b.start == entry) found(RaxWay::kNothing, 0);
            for (u32 k = w.predAt[block]; k < w.predAt[block + 1]; ++k)
                if (const u32 i = w.preds[k]; !(w.reached[i] >> how & 1)) { w.reached[i] |= 1u << how; w.todo.push_back({i, how}); }
        };
        for (u32 i = 0; i < count; ++i) {
            const u32 end = blocks[i].firstInsn + blocks[i].insnCount;
            const Instruction& in = insns[end - 1];
            if (in.isReturn()) scan(i, end - 1, 0);
            else if (in.hasTarget && !in.neverJumps() && (in.isCondJump() || in.isUncondJump()) && blockAt(in.target) == kNone) found(before(i, end - 1) ? RaxWay::kBehind : 0, in.target);
            else if (!in.hasTarget && in.isUncondJump() && !fn.switchAt(in.address)) found((tags[end - 1].rax & kWhat) == kClears ? RaxWay::kNothing : 0, 0);
        }
        while (!w.todo.empty()) {
            const auto [i, how] = w.todo.back();
            w.todo.pop_back();
            scan(i, blocks[i].firstInsn + blocks[i].insnCount, how);
        }

        for (u32 c = 0; c < count; ++c) {
            const BasicBlock& b = blocks[c];
            for (u32 at = w.directAt[c]; at < w.directAt[c + 1]; ++at) {
                const u32 k = w.directs[at];
                if (tags[k].ends & Worker::kProbe) continue;
                int budget = 24;
                bool used = false;
                const auto follow = [&](u32 i, u32 end, u32 block) {
                    for (; i < end; ++i) {
                        if (tags[i].rax & kReads) { used = true; return; }
                        if ((tags[i].rax & kWhat) != kKeeps) return;
                    }
                    for (u32 s = w.succAt[block]; s < w.succAt[block + 1]; ++s) w.open.push_back(w.edges[s].to);
                };
                w.open.clear();
                follow(k + 1, b.firstInsn + b.insnCount, c);
                w.done.clear();
                while (!w.open.empty() && !used && budget--) {
                    const u32 i = w.open.back();
                    w.open.pop_back();
                    if (std::find(w.done.begin(), w.done.end(), i) != w.done.end()) continue;
                    w.done.push_back(i);
                    follow(blocks[i].firstInsn, blocks[i].firstInsn + blocks[i].insnCount, i);
                }
                if (used) w.used.push_back(insns[k].target);
            }
        }
    }
    item.waysCount = static_cast<u32>(w.ways.size()) - item.ways;
    if (pc) findBased(fn, w);
    if (x64) findHidden(fn, w);

    item.refsCount = static_cast<u32>(w.xrefs.size()) - item.refs;
    item.usedCount = static_cast<u32>(w.used.size()) - item.used;
    item.handedCount = static_cast<u32>(w.handed.size()) - item.handed;
    item.tailsCount = static_cast<u32>(w.tails.size()) - item.tails;
    item.passesCount = static_cast<u32>(w.passes.size()) - item.passes;
    fn.fixedArgs = frame.variadicFrom();
    if (fn.fixedArgs >= 0) { fn.argMask &= (1 << fn.fixedArgs) - 1; fn.argPass = 0; w.passes.resize(passesFrom); item.passesCount = 0; }

    std::sort(w.data.begin() + item.data, w.data.end(), [](const DataItem& a, const DataItem& b) { return a.rva < b.rva; });
    size_t kept = item.data;
    for (size_t i = item.data; i < w.data.size(); ++i) {
        if (w.data[i].access & ~kAccAddr) touch(w.data[i].rva);
        if (kept > item.data && w.data[kept - 1].rva == w.data[i].rva) w.data[kept - 1].access |= w.data[i].access;
        else w.data[kept++] = w.data[i];
    }
    w.data.resize(kept);
    item.dataCount = static_cast<u32>(kept) - item.data;

    fn.thunk = count == 1 && insns[n - 1].flow == FlowKind::Jump && (n == 1 || (n == 2 && onUnix && (insns[0].mnemonic == ZYDIS_MNEMONIC_ENDBR64 || insns[0].mnemonic == ZYDIS_MNEMONIC_ENDBR32)));
    if (!fn.thunk) fn.slot = 0;

    std::sort(w.calls.begin(), w.calls.end());
    w.calls.erase(std::unique(w.calls.begin(), w.calls.end()), w.calls.end());
    fn.callees = w.keep.copy(w.calls.data(), w.calls.size());
    for (VA c : w.calls) if (c && !known_.has(c) && img.isExecutableVA(c)) w.fresh.push_back(c);
    item.freshCount = static_cast<u32>(w.fresh.size()) - item.fresh;
    w.calls.clear();
    return item;
}

bool Analyzer::looksLikeCode(VA va, const disasm::Disassembler& dis, bool after) const {
    const Image& img = *prog_.image();
    RVA rva = img.vaToRVA(va);
    u8 before = rva ? img.imageData()[rva - 1] : 0;
    if (!after && (va & 0xF) && before != 0xCC && before != 0xC3 && before != 0x90 && !prog_.isCodeByte(va - 1))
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

bool Analyzer::covered() const {
    const Image& img = *prog_.image();
    if (img.format() == Format::MachO) return true;
    u64 all = 0, have = 0;
    for (const auto& s : img.sections()) if (img.isCodeSection(img.rvaToVA(s.rva))) all += s.rawSize;
    for (const auto& [from, to] : img.functionRanges()) if (img.isCodeSection(img.rvaToVA(from))) have += to - from;
    return have * 2 > all;
}

std::vector<VA> Analyzer::sweep(bool first) {
    const Image& img = *prog_.image();
    const auto isCode = [&](RVA r) { return prog_.isCodeByte(img.rvaToVA(r)); };
    if (first) {
        gaps_.clear();
        for (const auto& s : img.sections()) {
            if (!s.executable || s.name.rfind(".plt", 0) == 0 || s.name == ".iplt") continue;
            const RVA end = std::min<RVA>(s.rva + s.rawSize, img.imageSize());
            for (RVA r = s.rva; r < end;) {
                while (r < end && isCode(r)) ++r;
                const RVA from = r;
                while (r < end && !isCode(r)) ++r;
                if (r > from) gaps_.push_back({from, r});
            }
        }
    }
    const u8* mem = img.imageData();
    std::vector<VA> found(gaps_.size(), 0);
    pool_.parallelWork(0, gaps_.size(), 16, [&](size_t i, unsigned w) {
        auto& [r, end] = gaps_[i];
        const Disassembler& dis = workers_[w]->dis;
        ZydisDecodedInstruction d;
        ZydisDecodedOperand o[ZYDIS_MAX_OPERAND_COUNT];
        Instruction in;
        while (r < end) {
            if (isCode(r) || mem[r] == 0xCC || mem[r] == 0) { ++r; continue; }
            const VA va = img.rvaToVA(r);
            if (mem[r] == 0x68 && r >= 6 && r + 10 <= end && mem[r + 5] == 0xE9 && mem[r - 6] == 0xFF) { r += 10; continue; }
            if (dis.decode(va, mem + r, static_cast<size_t>(std::min<RVA>(15, end - r)), in, d, o) &&
                (in.mnemonic == ZYDIS_MNEMONIC_NOP || (in.mnemonic == ZYDIS_MNEMONIC_XCHG && o[0].reg.value == o[1].reg.value) ||
                 (in.mnemonic == ZYDIS_MNEMONIC_LEA && o[1].mem.base == o[0].reg.value && o[1].mem.index == ZYDIS_REGISTER_NONE && !o[1].mem.disp.value))) { r += in.length; continue; }
            const bool dead = in.isUncondJump() && in.hasTarget && prog_.isCodeByte(in.target) && !known_.has(in.target);
            if (!dead && !known_.has(va) && looksLikeCode(va, dis, true)) { found[i] = va; return; }
            r = (r + 16) & ~15ull;
        }
    });
    std::erase(found, 0);
    std::erase_if(gaps_, [](const auto& g) { return g.first >= g.second; });
    return found;
}

std::vector<VA> Analyzer::gapSeeds(bool first) {
    const Image& img = *prog_.image();
    const u8* mem = img.imageData();
    std::vector<u32> marked;
    for (auto& w : workers_) { marked.insert(marked.end(), w->ends.begin(), w->ends.end()); w->ends.clear(); }
    if (img.format() == Format::Elf) return covered() ? std::vector<VA>{} : sweep(first);
    if (img.isUnix() && !img.functionStarts().empty() && covered()) return {};

    const auto fits = [&](RVA r, const Disassembler& dis) {
        const VA va = img.rvaToVA(r);
        if (mem[r] == 0xCC || mem[r] == 0x90 || prog_.isCodeByte(va) || (touched_[r >> 6] >> (r & 63) & 1)) return false;
        if (!r || (mem[r - 1] != 0xCC && mem[r - 1] != 0x90 && !prog_.isCodeByte(va - 1))) return false;
        if (known_.has(va) || ownerOf((u32)r)) return false;
        u32 t[2];
        std::memcpy(t, mem + r, 8);
        if (t[0] < r && t[1] < r && r - t[0] < 0x40000 && r - t[1] < 0x40000) return false;
        return looksLikeCode(va, dis);
    };
    std::vector<VA> out;
    std::vector<std::pair<RVA, RVA>> parts;
    for (const auto& s : img.sections()) {
        if (!img.isCodeSection(img.rvaToVA(s.rva))) continue;
        const RVA end = std::min<RVA>(s.rva + s.rawSize, img.imageSize());
        for (RVA r = (s.rva + 15) & ~15ull; r < end; r += 1 << 20) parts.push_back({r, std::min<RVA>(end, r + (1 << 20))});
    }
    if (first) {
        std::vector<std::vector<VA>> found(parts.size());
        pool_.parallelWork(0, parts.size(), 1, [&](size_t i, unsigned w) {
            for (RVA r = parts[i].first; r + 16 <= parts[i].second; r += 16)
                if (fits(r, workers_[w]->dis)) found[i].push_back(img.rvaToVA(r));
        });
        for (auto& f : found) out.insert(out.end(), f.begin(), f.end());
        return out;
    }
    std::sort(marked.begin(), marked.end());
    marked.erase(std::unique(marked.begin(), marked.end()), marked.end());
    std::vector<char> good(marked.size(), 0);
    pool_.parallelWork(0, marked.size(), 64, [&](size_t i, unsigned w) {
        const RVA r = marked[i];
        const auto in = std::upper_bound(parts.begin(), parts.end(), r, [](RVA v, const auto& p) { return v < p.first; });
        good[i] = in != parts.begin() && r + 16 <= std::prev(in)->second && fits(r, workers_[w]->dis);
    });
    for (size_t i = 0; i < marked.size(); ++i) if (good[i]) out.push_back(img.rvaToVA(marked[i]));
    return out;
}

std::vector<VA> Analyzer::pointerSeeds(const Items& items) {
    const Image& img = *prog_.image();
    std::vector<char> code(img.sections().size(), 0);
    for (const auto& w : workers_) for (size_t i = 0; i < code.size(); ++i) code[i] |= w->inSection[i];

    const auto possible = [&](VA to) {
        const Section* s = img.sectionForVA(to);
        return s && code[s - img.sections().data()] && !known_.has(to) && !prog_.isCodeByte(to);
    };
    std::vector<VA> all;
    const auto gather = [&](size_t n, size_t step, auto&& each) {
        std::vector<std::vector<VA>> found((n + step - 1) / step);
        pool_.parallelWork(0, found.size(), 1, [&](size_t i, unsigned) {
            for (size_t k = i * step; k < std::min(n, (i + 1) * step); ++k) each(k, found[i]);
        });
        for (const auto& f : found) all.insert(all.end(), f.begin(), f.end());
    };

    for (const auto& round : items)
        gather(round.second.size(), 1024, [&](size_t i, std::vector<VA>& found) {
            const Item& it = round.second[i];
            const DataItem* d = workers_[it.worker]->data.data() + it.data;
            for (u32 k = 0; k < it.dataCount; ++k)
                if (d[k].access == kAccAddr) if (const VA to = img.rvaToVA(d[k].rva); possible(to)) found.push_back(to);
        });

    const size_t ptr = img.is64() ? 8 : 4;
    for (size_t i = 0; i < code.size(); ++i) {
        if (code[i]) continue;
        const Section& s = img.sections()[i];
        const RVA end = std::min<RVA>(s.rva + std::min(s.rawSize, std::max(s.virtualSize, 1u)), img.imageSize());
        if (end <= s.rva) continue;
        gather((end - s.rva) / ptr, 1 << 16, [&](size_t k, std::vector<VA>& found) {
            const RVA r = s.rva + k * ptr;
            u64 v = 0;
            std::memcpy(&v, img.imageData() + r, ptr);
            if (!v) return;
            if (const auto to = img.absToVA(r, v, (int)ptr); to && possible(*to)) found.push_back(*to);
        });
    }

    if (!img.is64())
        for (size_t i = 0; i < code.size(); ++i) {
            if (!code[i]) continue;
            const Section& s = img.sections()[i];
            for (RVA r = (s.rva + 15) & ~15ull; r + 5 < std::min<RVA>(s.rva + s.rawSize, img.imageSize()); r += 16) {
                const u8* p = img.imageData() + r;
                if (p[0] == 0x8B && p[1] == 0xFF) p += 2;
                if (p[0] == 0x55 && p[1] == 0x8B && p[2] == 0xEC && possible(img.rvaToVA(r))) all.push_back(img.rvaToVA(r));
            }
        }

    std::unordered_set<VA> tried;
    std::erase_if(all, [&](VA to) { return !tried.insert(to).second; });
    std::vector<char> good(all.size(), 0);
    pool_.parallelWork(0, all.size(), 64, [&](size_t i, unsigned w) { good[i] = looksLikeCode(all[i], workers_[w]->dis); });
    std::vector<VA> out;
    for (size_t i = 0; i < all.size(); ++i) {
        if (!good[i]) continue;
        if (const u32 owner = ownerOf((u32)img.vaToRVA(all[i]))) {
            const VA fn = img.rvaToVA(owner);
            auto& more = extra_[fn];
            if (more.empty()) out.push_back(fn);
            more.push_back(all[i]);
        } else out.push_back(all[i]);
    }
    return out;
}

void Analyzer::passStackArgs(Tails tails) {
    FunctionMap& fns = prog_.functions();
    std::sort(tails.begin(), tails.end(), [](const auto& a, const auto& b) { return a.second != b.second ? a.second < b.second : a.first < b.first; });
    std::vector<VA> todo;
    for (size_t i = 0; i < tails.size(); ++i) if (tails[i].second && (!i || tails[i].second != tails[i - 1].second)) todo.push_back(tails[i].second);
    while (!todo.empty()) {
        const VA to = todo.back();
        todo.pop_back();
        const size_t t = fns.indexOf(to);
        if (t == FunctionMap::kNone || !fns.at(t).stackArgs) continue;
        for (auto it = std::lower_bound(tails.begin(), tails.end(), to, [](const auto& e, VA v) { return e.second < v; }); it != tails.end() && it->second == to; ++it) {
            const size_t f = fns.indexOf(it->first);
            if (f == FunctionMap::kNone || fns.at(f).stackArgs >= fns.at(t).stackArgs) continue;
            fns.at(f).stackArgs = fns.at(t).stackArgs;
            todo.push_back(it->first);
        }
    }
}

void Analyzer::countStackArgs() {
    std::vector<Function*> fns;
    for (auto& [va, fn] : prog_.functions()) fns.push_back(&fn);
    for (bool more = true; more;) {
        more = false;
        for (Function* f : fns) {
            const Instruction& last = f->insns.back();
            if (f->retPop || f->thunk || f->noreturn || !last.isUncondJump() || !last.hasTarget || std::any_of(f->insns.begin(), f->insns.end(), [](const Instruction& in) { return in.isReturn(); })) continue;
            const Function* to = prog_.function(last.target);
            for (int hop = 0; to && to->thunk && hop < 4; ++hop) to = to->jump().hasTarget ? prog_.function(to->jump().target) : nullptr;
            if (to && to != f && to->retPop) { f->retPop = to->retPop; more = true; }
        }
    }
    std::vector<Tails> tails(fns.size() / 1024 + 1);
    std::vector<std::mutex> locks(tails.size());
    pool_.parallelFor(0, fns.size(), [&](size_t n) {
        Function& f = *fns[n];
        disasm::Disassembler dis(prog_.image()->bitness());
        struct State { bool sp = true, bp = false; i64 spAt = 0, bpAt = 0; };
        std::vector<State> in(f.blocks.size());
        std::vector<char> queued(f.blocks.size(), 0);
        std::vector<size_t> todo{f.blockIndex(f.entry)};
        queued[todo[0]] = 1;
        i64 args = f.stackArgs;
        while (!todo.empty()) {
            const BasicBlock* b = &f.blocks[todo.back()];
            State s = in[todo.back()];
            todo.pop_back();
            int pushes = 0;
            std::optional<i64> size;
            const auto probe = [&] { if (size) s.spAt -= *size; else s.sp = false; };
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
                    if (raw.hasTarget && stackProbe(*prog_.image(), raw.target)) { probe(); pushes = 0; continue; }
                    i64 pops = prog_.image()->isUnix() ? 0 : pushes * 4;
                    const Function* c = raw.hasTarget ? prog_.function(raw.target) : nullptr;
                    for (int hop = 0; c && c->thunk && hop < 4; ++hop) c = c->jump().hasTarget ? prog_.function(c->jump().target) : nullptr;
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
                if (isReg(0, ZYDIS_REGISTER_EAX) && (o[0].actions & ZYDIS_OPERAND_ACTION_MASK_WRITE)) {
                    size.reset();
                    if (d.mnemonic == ZYDIS_MNEMONIC_MOV && imm) size = o[1].imm.value.s;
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
                    else if (d.mnemonic == ZYDIS_MNEMONIC_SUB && isReg(1, ZYDIS_REGISTER_EAX)) probe();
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
            if (const Instruction& last = f.insns[b->firstInsn + b->insnCount - 1]; s.sp && !s.spAt && last.hasTarget && (last.isUncondJump() || last.isCondJump()) && !f.block(last.target)) {
                std::lock_guard<std::mutex> hold(locks[n / 1024]);
                tails[n / 1024].push_back({f.entry, last.target});
            }
            for (VA v : b->succs)
                if (const size_t t = f.blockIndex(v); !queued[t]) { queued[t] = 1; in[t] = s; todo.push_back(t); }
        }
        if (!f.thunk && !(f.retPop % 4)) args = std::max<i64>(args, f.retPop / 4);
        f.stackArgs = static_cast<u8>(std::min<i64>(args, 60));
    });
    Tails all;
    for (const Tails& t : tails) all.insert(all.end(), t.begin(), t.end());
    passStackArgs(std::move(all));
}

struct Links {
    struct Link { u32 to, from; u16 mask; bool call; };
    struct End { u32 from; u16 mask; bool call; };

    Links(size_t nodes, const std::vector<std::vector<Link>>& parts, ThreadPool& pool) : first(nodes + 1, 0) {
        pool.parallelWork(0, parts.size(), 1, [&](size_t i, unsigned) { for (const Link& l : parts[i]) std::atomic_ref<u32>(first[l.to + 1]).fetch_add(1, std::memory_order_relaxed); });
        for (size_t i = 1; i < first.size(); ++i) first[i] += first[i - 1];
        list.resize(first.back());
        std::vector<u32> at(first.begin(), first.end() - 1);
        pool.parallelWork(0, parts.size(), 1, [&](size_t i, unsigned) { for (const Link& l : parts[i]) list[std::atomic_ref<u32>(at[l.to]).fetch_add(1, std::memory_order_relaxed)] = {l.from, l.mask, l.call}; });
        pool.parallelWork(0, nodes, 2048, [&](size_t i, unsigned) {
            if (first[i + 1] - first[i] > 1)
                std::sort(list.data() + first[i], list.data() + first[i + 1], [](const End& a, const End& b) { return a.call != b.call ? a.call : a.from != b.from ? a.from < b.from : a.mask < b.mask; });
        });
    }
    std::span<const End> to(u32 node) const { return {list.data() + first[node], first[node + 1] - first[node]}; }

    std::vector<u32> first;
    RawVector<End>   list;
};

void Analyzer::findHanded() {
    FunctionMap& fns = prog_.functions();
    const Abi& abi = workers_[0]->abi;
    if (!abi.handed()) return;
    std::vector<u32> todo;
    std::vector<u32> broken(fns.size(), 0);
    pool_.parallelWork(0, fns.size(), 4096, [&](size_t i, unsigned) { broken[i] = std::exchange(fns.at(i).outMask, 0); });
    std::vector<u32> read(fns.size(), 0);
    std::mutex lock;
    for (bool more = true; more;) {
        std::vector<std::pair<u32, u32>> found, leaks;
        pool_.parallelWork(0, fns.size(), 1024, [&](size_t i, unsigned w) {
            const Function& f = fns.at(i);
            const auto brokenBy = [&](VA to) { const size_t t = fns.indexOf(to); return t == FunctionMap::kNone || fns.at(t).noreturn ? 0u : broken[t]; };
            if (std::none_of(f.callees.begin(), f.callees.end(), [&](VA c) { return brokenBy(c) != 0; })) return;
            u32 left = 0;
            for (const BasicBlock& from : f.blocks)
                for (u32 c = from.firstInsn; c < from.firstInsn + from.insnCount; ++c) {
                    const u32 mask = f.insns[c].isCall() && f.insns[c].hasTarget ? brokenBy(f.insns[c].target) : 0;
                    if (!mask) continue;
                    u32 used = 0;
                    std::vector<u32> seen(f.blocks.size(), 0);
                    std::vector<std::pair<u32, u32>> open;
                    const auto run = [&](const BasicBlock& b, u32 k, u32 m) {
                        ZydisDecodedInstruction d;
                        ZydisDecodedOperand o[ZYDIS_MAX_OPERAND_COUNT];
                        for (; k < b.firstInsn + b.insnCount && m; ++k) {
                            const Instruction& in = f.insns[k];
                            if (in.isReturn()) { left |= m; return; }
                            if (in.isCall()) { if (in.hasTarget) m &= ~brokenBy(in.target); continue; }
                            if (in.mnemonic == ZYDIS_MNEMONIC_NOP || !workers_[w]->dis.reDecode(in, d, o)) continue;
                            const Effects x = effectsOf(workers_[w]->args, d, o);
                            used |= x.read & m;
                            m &= ~(x.read | x.written);
                        }
                        if (m) for (const VA s : b.succs) if (const size_t t = f.blockIndex(s); t != Function::kNoBlock && m & ~seen[t]) { seen[t] |= m; open.push_back({static_cast<u32>(t), m}); }
                    };
                    run(from, c + 1, mask);
                    while (!open.empty()) {
                        const auto [t, m] = open.back();
                        open.pop_back();
                        run(f.blocks[t], f.blocks[t].firstInsn, m);
                    }
                    if (used) { std::lock_guard<std::mutex> hold(lock); found.push_back({static_cast<u32>(fns.indexOf(f.insns[c].target)), used}); }
                }
            left &= abi.kept() & ~f.savedMask & ~broken[i];
            if (left) { std::lock_guard<std::mutex> hold(lock); leaks.push_back({static_cast<u32>(i), left}); }
        });
        for (const auto& [t, m] : found) read[t] |= m;
        more = false;
        for (const auto& [i, m] : leaks) if (m & ~broken[i]) { broken[i] |= m; more = true; }
    }
    for (size_t i = 0; i < read.size(); ++i) if (read[i]) { fns.at(i).outMask |= read[i]; todo.push_back(static_cast<u32>(i)); }
    const std::function<bool(u32, int, int)> writes = [&](u32 i, int reg, int depth) {
        const Function& f = fns.at(i);
        if (writes_[i] >> reg & 1) return true;
        if (depth > 3 || !(f.clobbers >> reg & 1)) return false;
        const auto in = [&](VA to) { const size_t t = fns.indexOf(to); return t != FunctionMap::kNone && t != i && !fns.at(t).noreturn && writes(static_cast<u32>(t), reg, depth + 1); };
        return std::any_of(f.callees.begin(), f.callees.end(), in) || (!f.insns.empty() && f.insns.back().isUncondJump() && f.insns.back().hasTarget && !f.block(f.insns.back().target) && in(f.insns.back().target));
    };
    const auto give = [&](VA to, u32 mask) {
        for (int hop = 0; hop < 5; ++hop) {
            const size_t i = fns.indexOf(to);
            if (i == FunctionMap::kNone) return;
            Function& f = fns.at(i);
            u32 kept = 0;
            for (int r = 0; r < 32; ++r) if (mask >> r & 1 && (abi.kept() >> r & 1 ? broken[i] >> r & 1 : writes(static_cast<u32>(i), r, 0))) kept |= 1u << r;
            if (kept & ~f.outMask) { f.outMask |= kept; todo.push_back(static_cast<u32>(i)); }
            if (!f.thunk || !f.jump().hasTarget) return;
            to = f.jump().target;
        }
    };
    for (const auto& w : workers_) for (const Pass& p : w->handed) if (p.mask) give(p.to, abi.places(p.mask));
    ZydisDecodedInstruction d;
    ZydisDecodedOperand o[ZYDIS_MAX_OPERAND_COUNT];
    while (!todo.empty()) {
        const Function& f = fns.at(todo.back());
        todo.pop_back();
        if (f.thunk) continue;
        for (const BasicBlock& b : f.blocks) {
            const Instruction& last = f.insns[b.firstInsn + b.insnCount - 1];
            if (last.isUncondJump() && last.hasTarget && !f.block(last.target)) { give(last.target, f.outMask); continue; }
            if (!last.isReturn()) continue;
            u32 left = f.outMask;
            for (u32 k = b.firstInsn + b.insnCount; k-- > b.firstInsn && left;) {
                const Instruction& in = f.insns[k];
                if (in.isCall()) { if (in.hasTarget) give(in.target, left); break; }
                if (workers_[0]->dis.reDecode(in, d, o)) left &= ~effectsOf(workers_[0]->args, d, o).written;
            }
        }
    }
}

std::pair<u16, u16> Analyzer::givenAt(const Function& f, size_t call, Worker& w) const {
    const Image& img = *prog_.image();
    const Worker::Kind kind{img.is64(), img.format() != Format::PE || img.subsystem() != 1, img.lowAddresses() || img.hasBased()};
    u16 set = 0, read = 0, wrote = 0;
    for (size_t k = call, steps = 0; steps < 24; ++steps) {
        if (!k) return {set, 0};
        const Instruction& in = f.insns[--k];
        if (in.fallthrough() != f.insns[k + 1].address || in.isUncondJump() || in.isReturn()) return {set, 0};
        if (in.isCall()) return {set, static_cast<u16>(~wrote)};
        if (in.isCondJump()) continue;
        const u64 rva = in.address - img.imageBase();
        Instruction again;
        const auto shape = w.decode(in.address, img.imageData() + rva, static_cast<size_t>(img.imageSize() - rva), again, kind);
        if (!shape) return {set, 0};
        const Worker::Known& known = *shape.extra;
        set |= known.fx.wr & ~read;
        wrote |= known.fx.wr;
        read |= known.reads;
    }
    return {set, 0};
}

void Analyzer::settle(Items& items) {
    FunctionMap& fns = prog_.functions();
    fns.settle(pool_);
    if (!fns.replaced()) return;
    for (auto& [entries, list] : items)
        pool_.parallelWork(0, list.size(), 1024, [&, entries = entries, &list = list](size_t i, unsigned) {
            if (list[i].high && &fns.at(fns.indexOf(entries[i].first)) != &entries[i].second) list[i].high = 0;
        });
}

std::vector<const Analyzer::Item*> Analyzer::itemsOf(const Items& items) {
    const FunctionMap& fns = prog_.functions();
    std::vector<const Item*> home(fns.size(), nullptr);
    for (const auto& [entries, list] : items)
        pool_.parallelWork(0, list.size(), 2048, [&, entries = entries, &list = list](size_t i, unsigned) {
            if (!list[i].high) return;
            if (const size_t f = fns.indexOf(entries[i].first); f != FunctionMap::kNone && !home[f]) home[f] = &list[i];
        });
    return home;
}

void Analyzer::spreadFacts(const std::vector<const Item*>& home) {
    FunctionMap& fns = prog_.functions();
    const VA base = prog_.image()->imageBase();
    struct alignas(8) Facts {
        u16 args, pass;
        u32 clobbers;
        u64 bits() const { return std::bit_cast<u64>(*this); }
    };
    std::vector<Facts> facts(fns.size());
    constexpr size_t kStep = 1024;
    const size_t steps = (fns.size() + kStep - 1) / kStep;
    std::vector<std::vector<Links::Link>> parts(steps + workers_.size());
    const u32 kAll = workers_[0]->abi.scratch;
    pool_.parallelWork(0, fns.size(), kStep, [&](size_t i, unsigned) {
        fns.ahead(i);
        if (!(i % kStep)) parts[i / kStep].reserve(kStep * 12);
        const Function& f = fns.at(i);
        facts[i] = {f.argMask, f.argPass, f.hasUnresolvedIndirect ? kAll : f.clobbers};
        if (f.hasUnresolvedIndirect) return;
        for (VA c : f.callees) {
            const size_t t = fns.indexOf(c);
            if (t == FunctionMap::kNone) facts[i].clobbers = kAll;
            else parts[i / kStep].push_back({(u32)t, (u32)i, 0, true});
        }
    });
    pool_.parallelWork(0, workers_.size(), 1, [&](size_t i, unsigned) {
        for (const Pass& p : workers_[i]->passes) {
            const size_t f = fns.indexOf(p.from), t = fns.indexOf(p.to);
            if (f != FunctionMap::kNone && t != FunctionMap::kNone) parts[steps + i].push_back({(u32)t, (u32)f, p.mask, false});
        }
    });
    const Links links(fns.size(), parts, pool_);

    std::vector<u32> todo(fns.size());
    std::vector<char> queued(fns.size(), 0);
    for (u32 i = 0; i < todo.size(); ++i) todo[i] = i;
    const auto spread = [&] {
        std::vector<std::vector<u32>> next(workers_.size());
        const auto from = [&](u32 t, std::vector<u32>& out) {
            std::atomic_ref<char>(queued[t]).store(0, std::memory_order_relaxed);
            std::atomic_thread_fence(std::memory_order_seq_cst);
            const u64 to = std::atomic_ref<u64>(reinterpret_cast<u64&>(facts[t])).load(std::memory_order_relaxed);
            for (const Links::End& e : links.to(t)) {
                const u64 give = to & Facts{e.mask, e.mask, e.call ? ~0u : 0u}.bits();
                const std::atomic_ref<u64> f(reinterpret_cast<u64&>(facts[e.from]));
                if (!(give & ~f.load(std::memory_order_relaxed)) || !(give & ~f.fetch_or(give))) continue;
                if (!std::atomic_ref<char>(queued[e.from]).exchange(1)) out.push_back(e.from);
            }
        };
        while (!todo.empty()) {
            if (todo.size() < 512) {
                const u32 t = todo.back();
                todo.pop_back();
                from(t, todo);
                continue;
            }
            pool_.parallelWork(0, todo.size(), 256, [&](size_t i, unsigned w) { from(todo[i], next[w]); });
            todo.clear();
            for (auto& n : next) { todo.insert(todo.end(), n.begin(), n.end()); n.clear(); }
        }
    };
    spread();

    const Abi& abi = workers_[0]->abi;
    const u16 whole = static_cast<u16>((1u << abi.ints) - 1);
    if (prog_.image()->is64()) {
        std::vector<u32> open;
        for (u32 i = 0; i < facts.size(); ++i) if (facts[i].pass & ~facts[i].args & whole) open.push_back(i);
        std::vector<u16> given(open.size(), 0);
        pool_.parallelWork(0, open.size(), 64, [&](size_t n, unsigned w) {
            const u32 t = open[n];
            const u32 entry = static_cast<u32>(fns.at(t).entry - base);
            const u16 wanted = facts[t].pass & ~facts[t].args & whole;
            const auto from = links.to(t);
            u16 some = 0, against = 0;
            int sites = 0;
            for (size_t k = 0; k < from.size() && sites < 24; ++k) {
                if (!from[k].call) continue;
                const Item& it = *home[from[k].from];
                const Site* const all = workers_[it.worker]->sites.data() + it.sites;
                for (u32 c = 0; c < it.sitesCount && sites < 24; ++c) {
                    if (all[c].target != entry) continue;
                    ++sites;
                    const auto [set, lost] = givenAt(fns.at(from[k].from), all[c].insn, *workers_[w]);
                    some |= set;
                    against |= lost;
                }
            }
            u16 got = some & ~against & wanted;
            for (int r = 0; r < abi.ints; ++r) if (!((facts[t].args | got) >> r & 1)) { got &= static_cast<u16>((1u << r) - 1); break; }
            given[n] = got;
        });
        for (size_t n = 0; n < open.size(); ++n)
            if (given[n]) { facts[open[n]].args |= given[n]; if (!queued[open[n]]) { queued[open[n]] = 1; todo.push_back(open[n]); } }
        spread();
    }

    if (const u16 extras = abi.extras()) {
        std::vector<u32> open;
        for (u32 i = 0; i < facts.size(); ++i) if (facts[i].args & extras) open.push_back(i);
        std::vector<u16> valid(facts.size(), 0);
        pool_.parallelWork(0, open.size(), 16, [&](size_t n, unsigned w) {
            const u32 t = open[n];
            const u32 entry = static_cast<u32>(fns.at(t).entry - base);
            const auto from = links.to(t);
            u16 some = 0, against = 0, open = 0;
            int sites = 0;
            for (size_t k = 0; k < from.size() && sites < 48; ++k) {
                if (!from[k].call) continue;
                const Item& it = *home[from[k].from];
                const Site* const all = workers_[it.worker]->sites.data() + it.sites;
                for (u32 c = 0; c < it.sitesCount && sites < 48; ++c) {
                    if (all[c].target != entry) continue;
                    ++sites;
                    const auto [set, lost] = givenAt(fns.at(from[k].from), all[c].insn, *workers_[w]);
                    some |= set;
                    against |= lost;
                    open |= static_cast<u16>(~lost);
                }
            }
            valid[t] = facts[t].args & extras & (sites ? (some & ~against) | (open & 0xFF) : extras);
        });
        for (bool more = true; more;) {
            more = false;
            for (const u32 t : open)
                for (const Links::End& l : links.to(t))
                    if (const u16 now = valid[t] | (valid[l.from] & l.mask & facts[t].args & extras); now != valid[t]) { valid[t] = now; more = true; }
        }
        for (const u32 t : open) facts[t].args &= ~(extras & ~valid[t]);
    }

    writes_.assign(fns.size(), 0);
    pool_.parallelWork(0, fns.size(), 1024, [&](size_t i, unsigned) {
        fns.ahead(i);
        Function& f = fns.at(i);
        f.argMask = facts[i].args & abi.all();
        f.inMask |= abi.places(facts[i].args & abi.extras());
        f.argPass = facts[i].pass;
        writes_[i] = f.clobbers;
        f.clobbers = facts[i].clobbers;
    });
}

VA Analyzer::slotOf(const Instruction& in, const Disassembler& dis) const {
    const Image& img = *prog_.image();
    if (img.is64() && in.bytes[0] == 0xFF && !(in.bytes[1] >> 6 == 0 && ((in.bytes[1] & 7) == 4 || (in.bytes[1] & 7) == 5))) return 0;
    ZydisDecodedInstruction d;
    ZydisDecodedOperand ops[ZYDIS_MAX_OPERAND_COUNT];
    if (!dis.reDecode(in, d, ops) || ops[0].type != ZYDIS_OPERAND_TYPE_MEMORY) return 0;
    const auto t = memTarget(img, in.address, d, ops[0]);
    return t ? *t : 0;
}

bool Analyzer::endsItself(const Instruction* insns, size_t at, const Disassembler& dis) const {
    for (size_t k = at, steps = 0; k-- > 0 && steps < 8; ++steps) {
        if (insns[k].fallthrough() != insns[k + 1].address) return false;
        if (insns[k].isCall()) return !insns[k].hasTarget && selfSlots_.count(slotOf(insns[k], dis)) != 0;
    }
    return false;
}

bool Analyzer::findNoReturn(const std::vector<u32>& changed, size_t known, const Items& items) {
    const Image& img = *prog_.image();
    FunctionMap& fns = prog_.functions();

    std::vector<char> quiet(fns.size(), 1);
    if (known) {
        pool_.parallelWork(0, fns.size(), 4096, [&](size_t i, unsigned) { fns.ahead(i); quiet[i] = fns.at(i).noreturn; });
        for (const u32 i : changed) quiet[i] = 1;
    }
    struct Wait { u32 on, who; };
    std::vector<std::vector<Wait>> waits(workers_.size());
    struct Walk { std::vector<char> seen; std::vector<u32> todo; };
    std::vector<Walk> walks(workers_.size());

    const auto returns = [&](u32 who, unsigned w) {
        const Function& fn = fns.at(who);
        if (fn.returns) return true;
        auto& [seen, todo] = walks[w];
        const auto stuck = [&](VA target) {
            const size_t f = fns.indexOf(target);
            if (f == FunctionMap::kNone || !quiet[f]) return false;
            waits[w].push_back({(u32)f, who});
            return true;
        };
        const auto leavesForGood = [&](size_t k) {
            const Instruction& in = fn.insns[k];
            if (in.hasTarget) return stuck(in.target);
            const VA slot = slotOf(in, workers_[w]->dis);
            return deadSlots_.count(slot) || (endSlots_.count(slot) && endsItself(fn.insns.data(), k, workers_[w]->dis)) || (img.isUnix() && slot && prog_.namedNoReturn(slot));
        };
        seen.assign(fn.blocks.size(), 0);
        todo.assign(1, (u32)fn.blockIndex(fn.entry));
        seen[todo[0]] = 1;
        if (const Guarded* const guards = prog_.guardsOf(fn)) {
            const auto apart = [&](VA va) {
                const u32 at = static_cast<u32>(img.vaToRVA(va));
                return !img.is64() && std::any_of(guards->tries.begin(), guards->tries.end(), [&](const Guard& g) { return !g.cpp && (g.filter == at || (g.cleanup && g.handler == at)); });
            };
            for (u32 i = 0; i < fn.blocks.size(); ++i) if (fn.blocks[i].preds.empty() && !seen[i] && !apart(fn.blocks[i].start)) { seen[i] = 1; todo.push_back(i); }
        }
        if (const auto more = extra_.find(fn.entry); more != extra_.end())
            for (const VA va : more->second) if (const size_t i = fn.blockIndex(va); i != Function::kNoBlock && !seen[i]) { seen[i] = 1; todo.push_back(static_cast<u32>(i)); }
        while (!todo.empty()) {
            const BasicBlock& b = fn.blocks[todo.back()];
            todo.pop_back();
            bool dead = false;
            for (u32 k = b.firstInsn; k < b.firstInsn + b.insnCount && !dead; ++k)
                if (fn.insns[k].isCall() && leavesForGood(k)) dead = true;
            if (dead) continue;
            const Instruction& last = fn.insns[b.firstInsn + b.insnCount - 1];
            if (last.isReturn() || (b.succs.empty() && (b.term == FlowKind::Normal || b.term == FlowKind::Call))) return true;
            if (last.isUncondJump() && b.succs.empty() && !leavesForGood(b.firstInsn + b.insnCount - 1)) return true;
            if (last.isCondJump() && last.hasTarget && !last.neverJumps() && !fn.block(last.target) && !stuck(last.target)) return true;
            for (VA s : b.succs)
                if (const u32 i = (u32)fn.blockIndex(s); !seen[i]) { seen[i] = 1; todo.push_back(i); }
        }
        return false;
    };

    for (const VA va : throws_) if (const size_t i = fns.indexOf(va); i != FunctionMap::kNone) quiet[i] = 2;
    std::vector<u32> todo = known ? changed : std::vector<u32>(), waiting(fns.size(), 0);
    if (!known) {
        constexpr size_t kStep = 2048;
        struct Open { const Item* item; u32 fn; bool leads; };
        std::vector<std::vector<Open>> left;
        const VA base = img.imageBase();
        const auto settled = [&](const Open& o) {
            const u32* const goes = workers_[o.item->worker]->goes.data() + o.item->goes;
            const auto open = [&](u32 rva) {
                const size_t f = fns.indexOf(base + rva);
                return f != FunctionMap::kNone && std::atomic_ref<char>(quiet[f]).load(std::memory_order_relaxed);
            };
            if (!o.leads || std::any_of(goes, goes + o.item->path, open)) return false;
            std::atomic_ref<char>(quiet[o.fn]).store(0, std::memory_order_relaxed);
            return true;
        };
        for (const auto& [entries, list] : items) {
            const size_t from = left.size();
            left.resize(from + (list.size() + kStep - 1) / kStep);
            pool_.parallelWork(0, left.size() - from, 1, [&, entries = entries, &list = list](size_t part, unsigned) {
                for (size_t i = part * kStep; i < std::min(list.size(), (part + 1) * kStep); ++i) {
                    if (!list[i].high) continue;
                    const u32 f = static_cast<u32>(fns.indexOf(entries[i].first));
                    const Function& fn = entries[i].second;
                    if (quiet[f] == 2) continue;
                    if (fn.returns) { std::atomic_ref<char>(quiet[f]).store(0, std::memory_order_relaxed); continue; }
                    if (const Open o{&list[i], f, fn.leads}; !settled(o)) left[from + part].push_back(o);
                }
            });
        }
        for (size_t before = ~size_t(0), now = 0; before; before = now) {
            now = 0;
            for (const auto& l : left) now += l.size();
            if (now + now / 16 >= before) break;
            pool_.parallelWork(0, left.size(), 4, [&](size_t part, unsigned) { std::erase_if(left[part], settled); });
        }
        for (const auto& l : left) for (const Open& o : l) todo.push_back(o.fn);
    }
    std::erase_if(todo, [&](u32 i) { return quiet[i] == 2; });
    std::vector<std::pair<u32, u32>> chain(1);
    std::vector<char> queued(fns.size(), 0), back;
    while (!todo.empty()) {
        back.assign(todo.size(), 0);
        pool_.parallelWork(0, todo.size(), 64, [&](size_t i, unsigned w) {
            const size_t from = waits[w].size();
            back[i] = returns(todo[i], w);
            if (back[i]) waits[w].resize(from);
        });
        for (auto& list : waits) {
            for (const Wait& x : list) { chain.push_back({x.who, waiting[x.on]}); waiting[x.on] = (u32)chain.size() - 1; }
            list.clear();
        }
        for (size_t i = 0; i < todo.size(); ++i) if (back[i]) quiet[todo[i]] = 0;
        std::vector<u32> next;
        for (size_t i = 0; i < todo.size(); ++i) {
            if (!back[i]) continue;
            for (u32 at = waiting[todo[i]]; at; at = chain[at].second)
                if (const u32 who = chain[at].first; quiet[who] && !queued[who]) { queued[who] = 1; next.push_back(who); }
        }
        for (u32 who : next) queued[who] = 0;
        todo.swap(next);
    }
    pool_.parallelFor(0, fns.size(), [&](size_t i) { fns.at(i).noreturn = quiet[i] != 0; });
    bool more = false;
    for (size_t i = 0; i < fns.size(); ++i) {
        if (!quiet[i]) continue;
        const VA va = fns.at(i).entry;
        if (const u64 page = (va - img.imageBase()) >> 12; page >> 6 < deadPages_.size()) deadPages_[page >> 6] |= 1ull << (page & 63);
        more |= dead_.add(va);
    }
    return more;
}

std::vector<VA> Analyzer::lastCalls() const {
    const Image& img = *prog_.image();
    std::vector<std::pair<RVA, RVA>> parts;
    for (const Section& s : img.sections())
        for (RVA r = s.rva, end = std::min<RVA>(s.rva + s.rawSize, img.imageSize()); img.isCodeSection(img.rvaToVA(s.rva)) && r + 6 <= end; r += 1 << 20) parts.push_back({r, std::min<RVA>(end - 5, r + (1 << 20))});
    if (img.format() != Format::PE || parts.empty()) return {};
    const u8* mem = img.imageData();
    const RVA low = parts.front().first, high = parts.back().second;
    std::vector<std::vector<u32>> found(parts.size());
    pool_.parallelWork(0, parts.size(), 1, [&](size_t i, unsigned) {
        for (RVA r = parts[i].first; r < parts[i].second; ++r) {
            const u8* at = static_cast<const u8*>(std::memchr(mem + r, 0xE8, static_cast<size_t>(parts[i].second - r)));
            if (!at) break;
            r = at - mem;
            if (at[5] != 0xCC) continue;
            i32 by;
            std::memcpy(&by, at + 1, 4);
            const u64 to = r + 5 + static_cast<i64>(by);
            if (to > low && to < high && (mem[to - 1] == 0xCC || known_.has(img.rvaToVA(to)))) found[i].push_back(static_cast<u32>(to));
        }
        std::sort(found[i].begin(), found[i].end());
        found[i].erase(std::unique(found[i].begin(), found[i].end()), found[i].end());
    });
    std::vector<u32> all;
    for (const auto& f : found) all.insert(all.end(), f.begin(), f.end());
    std::sort(all.begin(), all.end());
    all.erase(std::unique(all.begin(), all.end()), all.end());
    std::vector<VA> out;
    for (const u32 r : all) out.push_back(img.rvaToVA(r));
    return out;
}

void Analyzer::peek(std::vector<VA>& batch, Items& items) {
    std::vector<VA> first = lastCalls();
    std::erase_if(first, [&](VA va) { return !known_.has(va) && !looksLikeCode(va, workers_[0]->dis); });
    if (first.empty()) return;
    for (const VA va : first) known_.add(va);
    std::erase_if(batch, [&](VA va) { return std::binary_search(first.begin(), first.end(), va); });
    while (!first.empty()) {
        FunctionMap::Entry* made = prog_.functions().grow(first.size());
        std::vector<Item> list(first.size());
        pool_.parallelWork(0, first.size(), 8, [&](size_t i, unsigned w) {
            list[i] = analyzeOne(FunctionMap::make(made + i, first[i]), *workers_[w]);
        });
        prog_.functions().made();
        std::vector<VA> behind;
        for (size_t i = 0; i < first.size(); ++i)
            if (const Function& f = made[i].second; f.thunk && f.jump().hasTarget && prog_.image()->isExecutableVA(f.jump().target) && known_.add(f.jump().target)) behind.push_back(f.jump().target);
        for (const Item& it : list)
            for (u32 k = 0; k < it.freshCount; ++k)
                if (const VA c = workers_[it.worker]->fresh[it.fresh + k]; known_.add(c)) batch.push_back(c);
        items.emplace_back(made, std::move(list));
        first = std::move(behind);
    }
    settle(items);
    findThrows();
    settleGuards();
    findNoReturn({}, 0, items);
}

void Analyzer::findThrows() {
    const Image& img = *prog_.image();
    if (throwSlots_.empty()) return;
    static constexpr u8 kThrown[] = {0x63, 0x73, 0x6D, 0xE0};
    const u8* mem = img.imageData();
    std::vector<std::pair<RVA, RVA>> parts;
    for (const Section& s : img.sections())
        for (RVA r = std::max<RVA>(s.rva, 1), end = std::min<RVA>(s.rva + s.rawSize, img.imageSize()); s.executable && r + 4 <= end; r += 1 << 20) parts.push_back({r, std::min<RVA>(end - 3, r + (1 << 20))});
    if (!std::exchange(throwsKnown_, true)) {
        std::vector<std::vector<u32>> sites(parts.size());
        pool_.parallelWork(0, parts.size(), 1, [&](size_t i, unsigned) {
            for (RVA r = parts[i].first; r < parts[i].second; ++r) {
                const u8* at = static_cast<const u8*>(std::memchr(mem + r, kThrown[3], static_cast<size_t>(parts[i].second - r) + 3));
                if (!at) break;
                r = at - mem;
                if (r >= 4 && !std::memcmp(at - 3, kThrown, 4) && at[-4] == (img.is64() ? 0xB9 : 0x68)) sites[i].push_back(static_cast<u32>(r - 4));
            }
        });
        for (const auto& l : sites) throwSites_.insert(throwSites_.end(), l.begin(), l.end());
    }
    for (const u32 r : throwSites_) {
        const VA va = img.rvaToVA(r);
        const Function* fn = prog_.functionContaining(va);
        if (!fn) continue;
        for (const Instruction& in : fn->insns)
            if (in.address >= va && in.address <= va + 64 && in.isCall() && !in.hasTarget && throwSlots_.count(slotOf(in, workers_[0]->dis))) { throws_.push_back(fn->entry); break; }
    }
    std::sort(throws_.begin(), throws_.end());
    throws_.erase(std::unique(throws_.begin(), throws_.end()), throws_.end());
}

void Analyzer::findExits(const std::vector<const Item*>& home) {
    const Image& img = *prog_.image();
    if (img.isUnix()) return;
    static constexpr int kAny = -1;
    static constexpr int kWide[] = {0x48, 0x83, 0xEC, 0x28, 0xE8, kAny, kAny, kAny, kAny, 0x48, 0xF7, 0xD8, 0x1B, 0xC0, 0xF7, 0xD8, 0xFF, 0xC8, 0x48, 0x83, 0xC4, 0x28, 0xC3};
    static constexpr int kNarrow[] = {0x55, 0x8B, 0xEC, 0xFF, 0x75, 0x08, 0xE8, kAny, kAny, kAny, kAny, 0xF7, 0xD8, 0x59, 0x1B, 0xC0, 0xF7, 0xD8, 0x48, 0x5D, 0xC3};
    const FunctionMap& fns = prog_.functions();
    std::vector<VA> named;
    for (size_t i = 0; i < img.symbolCount(); ++i) if (const auto s = img.symbol(i); s.name[0] == 'a' && !std::strcmp(s.name, "atexit")) named.push_back(img.rvaToVA(s.rva));
    std::mutex lock;
    pool_.parallelWork(0, fns.size(), 1024, [&](size_t i, unsigned) {
        fns.ahead(i);
        const Function& f = fns.at(i);
        if (f.insns.size() > 12) return;
        const u8* p = img.vaInImage(f.entry, 32) ? img.ptrFromVA(f.entry) : nullptr;
        const auto is = [&](const auto& want) { return p && std::equal(std::begin(want), std::end(want), p, [](int a, u8 b) { return a == kAny || a == b; }); };
        if (!(img.is64() ? is(kWide) : is(kNarrow)) && !std::binary_search(named.begin(), named.end(), f.entry)) return;
        std::lock_guard<std::mutex> hold(lock);
        exits_.push_back(f.entry);
    });
    if (exits_.empty()) return;
    std::sort(exits_.begin(), exits_.end());
    std::vector<u32> targets;
    for (const VA va : exits_) targets.push_back(static_cast<u32>(img.vaToRVA(va)));
    std::vector<std::vector<VA>> found(workers_.size());
    pool_.parallelWork(0, fns.size(), 1024, [&](size_t i, unsigned w) {
        if (!home[i]) return;
        const Item& it = *home[i];
        const Site* const all = workers_[it.worker]->sites.data() + it.sites;
        ZydisDecodedInstruction d;
        ZydisDecodedOperand o[ZYDIS_MAX_OPERAND_COUNT];
        for (u32 s = 0; s < it.sitesCount; ++s) {
            if (!std::binary_search(targets.begin(), targets.end(), all[s].target)) continue;
            const Function& f = fns.at(i);
            const size_t c = all[s].insn;
            for (size_t k = c, steps = 0; k-- > 0 && steps < 8; ++steps) {
                const Instruction& at = f.insns[k];
                if (at.isCall() || at.isUncondJump() || at.isCondJump() || !workers_[w]->dis.reDecode(at, d, o)) break;
                VA to = 0;
                if (img.is64() && o[0].type == ZYDIS_OPERAND_TYPE_REGISTER && o[0].reg.value == ZYDIS_REGISTER_RCX) {
                    if (d.mnemonic != ZYDIS_MNEMONIC_LEA || o[1].mem.base != ZYDIS_REGISTER_RIP) break;
                    to = at.fallthrough() + static_cast<u64>(o[1].mem.disp.value);
                } else if (!img.is64() && d.mnemonic == ZYDIS_MNEMONIC_PUSH) {
                    if (o[0].type != ZYDIS_OPERAND_TYPE_IMMEDIATE) break;
                    to = static_cast<u32>(o[0].imm.value.u);
                }
                if (!to) continue;
                found[w].push_back(to);
                break;
            }
        }
    });
    for (const auto& list : found) atExit_.insert(list.begin(), list.end());
}

std::vector<u32> Analyzer::stale(bool jumps, const Items& items) {
    const VA base = prog_.image()->imageBase();
    const FunctionMap& fns = prog_.functions();
    std::vector<char> bad(fns.size(), 0);
    const auto splits = [&](const Function& fn) {
        for (const BasicBlock& b : fn.blocks) {
            if (b.start == fn.entry || b.preds.empty() || fns.indexOf(b.start) == FunctionMap::kNone) continue;
            if (std::all_of(b.preds.begin(), b.preds.end(), [&](VA p) { const BasicBlock* from = fn.block(p); return from && (from->end != b.start || from->term == FlowKind::Jump); })) return true;
        }
        return false;
    };
    const Image& img = *prog_.image();
    const bool narrow = !img.is64() && img.format() == Format::PE;
    const auto runsOn = [&](const Function& fn) {
        for (size_t k = 0; k + 1 < fn.insns.size(); ++k)
            if (const Instruction& in = fn.insns[k]; in.isCall() && in.hasTarget && !(in.fallthrough() & 15) && fn.insns[k + 1].address == in.fallthrough() && fns.indexOf(in.fallthrough()) != FunctionMap::kNone && stackCheck(img, in.target)) return true;
        return false;
    };
    for (const auto& [entries, list] : items)
        pool_.parallelWork(0, list.size(), 1024, [&, entries = entries, &list = list](size_t i, unsigned) {
            const Item& it = list[i];
            if (!it.high) return;
            const u32* const goes = workers_[it.worker]->goes.data() + it.goes + it.path;
            const auto dead = [&](u32 rva) { return isDead(base + rva); };
            const size_t first = fns.firstFrom(base + it.low), last = fns.firstFrom(base + it.high);
            if ((narrow && runsOn(entries[i].second)) || std::any_of(goes, goes + it.calls, dead) || !std::all_of(goes + it.calls + it.jumps, goes + it.calls + it.jumps + it.assumed, dead) ||
                (jumps && (last - first > 1 || fns.at(first).entry != entries[i].first) && splits(entries[i].second))) bad[fns.indexOf(entries[i].first)] = 1;
        });
    std::vector<u32> out;
    for (u32 i = 0; i < bad.size(); ++i) if (bad[i]) out.push_back(i);
    return out;
}

std::vector<VA> Analyzer::rebuild(const std::vector<u32>& which, Items& items) {
    FunctionMap& fns = prog_.functions();
    const VA base = prog_.image()->imageBase();
    std::vector<Item*> homes(which.size(), nullptr);
    std::vector<std::vector<std::pair<VA, VA>>> old(which.size());
    for (size_t i = 0; i < which.size(); ++i) {
        const FunctionMap::Entry* e = &fns.begin()[static_cast<ptrdiff_t>(which[i])];
        for (auto& [first, list] : items) if (e >= first && e < first + list.size()) homes[i] = &list[static_cast<size_t>(e - first)];
        for (const BasicBlock& b : fns.at(which[i]).blocks)
            if (!old[i].empty() && old[i].back().second == b.start) old[i].back().second = b.end; else old[i].push_back({b.start, b.end});
    }

    for (const Item* it : homes) {
        Worker& w = *workers_[it->worker];
        for (u32 k = 0; k < it->dataCount; ++k) w.data[it->data + k] = {~0u, 0};
        for (u32 k = 0; k < it->refsCount; ++k) w.xrefs[it->refs + k].to = ~0u;
        for (u32 k = 0; k < it->passesCount; ++k) w.passes[it->passes + k].mask = 0;
        for (u32 k = 0; k < it->usedCount; ++k) w.used[it->used + k] = 0;
        for (u32 k = 0; k < it->handedCount; ++k) w.handed[it->handed + k].mask = 0;
        for (u32 k = 0; k < it->tailsCount; ++k) w.tails[it->tails + k].second = 0;
    }
    retired_ = true;
    pool_.parallelWork(0, which.size(), 16, [&](size_t i, unsigned w) {
        Function& fn = fns.at(which[i]);
        const VA entry = fn.entry;
        fn = {};
        fn.entry = entry;
        *homes[i] = analyzeOne(fn, *workers_[w]);
    });
    prog_.clearCodeMap();
    for (const auto& [entries, list] : items) pool_.parallelWork(0, list.size(), 1024, [&, entries = entries, &list = list](size_t i, unsigned) {
        if (!list[i].high) return;
        VA from = 0, to = 0;
        for (const BasicBlock& b : entries[i].second.blocks) {
            if (b.start == to) { to = b.end; continue; }
            if (to > from) prog_.markCode(static_cast<u32>(from - base), static_cast<u32>(to - base));
            from = b.start;
            to = b.end;
        }
        if (to > from) prog_.markCode(static_cast<u32>(from - base), static_cast<u32>(to - base));
    });
    std::vector<u32>& ends = workers_[0]->ends;
    for (const auto& list : old)
        for (const auto& [from, to] : list)
            for (VA r = ((from - base) + 15) & ~15ull; r <= ((to - base + 15) & ~15ull); r += 16) if (!prog_.isCodeByte(base + r)) ends.push_back(static_cast<u32>(r));
    std::vector<VA> more;
    for (const Item* it : homes)
        for (u32 k = 0; k < it->freshCount; ++k)
            if (const VA c = workers_[it->worker]->fresh[it->fresh + k]; known_.add(c)) more.push_back(c);
    return more;
}

template <class F>
static bool leavesNothing(std::span<const RaxWay> ways, F&& empty) {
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

static u8 floatReturn(const Image& img, const Function& f, const disasm::Disassembler& dis, std::vector<VA>& through, bool& given) {
    if (f.cut || f.thunk) return 0;
    struct At { size_t block; bool vec, rax; };
    std::vector<At> todo;
    std::vector<char> seen(f.blocks.size() * 4, 0);
    const auto add = [&](size_t b, bool vec, bool rax) {
        if (b == Function::kNoBlock) return;
        char& s = seen[b * 4 + vec * 2 + rax];
        if (!s) { s = 1; todo.push_back({b, vec, rax}); }
    };
    u8 w = 0;
    bool cleared = false;
    for (size_t b = 0; b < f.blocks.size(); ++b) {
        const BasicBlock& x = f.blocks[b];
        if (x.term == FlowKind::Return) add(b, false, false);
        else if (x.term == FlowKind::Jump && x.succs.empty() && x.insnCount) {
            const Instruction& j = f.insns[x.firstInsn + x.insnCount - 1];
            if (j.hasTarget) through.push_back(j.target);
        }
    }
    ZydisDecodedInstruction d;
    ZydisDecodedOperand o[ZYDIS_MAX_OPERAND_COUNT];
    int steps = 0;
    const auto readLater = [&](size_t block, u32 from) {
        std::vector<char> been(f.blocks.size(), 0);
        std::vector<std::pair<size_t, u32>> next{{block, from}};
        while (!next.empty()) {
            const auto [b, first] = next.back();
            next.pop_back();
            const BasicBlock& x = f.blocks[b];
            bool over = false;
            for (u32 i = first; i < x.insnCount && !over; ++i) {
                const Instruction& in = f.insns[x.firstInsn + i];
                if (in.flow == FlowKind::Return) break;
                if (++steps > 512 || in.isCall() || !dis.reDecode(in, d, o)) return true;
                for (int k = 0; k < d.operand_count; ++k) {
                    if (o[k].type != ZYDIS_OPERAND_TYPE_REGISTER || o[k].reg.value != ZYDIS_REGISTER_XMM0) continue;
                    if (o[k].actions & ZYDIS_OPERAND_ACTION_MASK_READ) return true;
                    over |= (o[k].actions & ZYDIS_OPERAND_ACTION_MASK_WRITE) != 0;
                }
            }
            if (!over) for (const VA t : x.succs) if (const size_t n = f.blockIndex(t); n != Function::kNoBlock && !been[n]) { been[n] = 1; next.push_back({n, 0}); }
        }
        return false;
    };
    while (!todo.empty()) {
        At at = todo.back();
        todo.pop_back();
        const BasicBlock& x = f.blocks[at.block];
        bool done = false;
        for (u32 i = x.insnCount; i-- > 0 && !done;) {
            const Instruction& in = f.insns[x.firstInsn + i];
            if (in.flow == FlowKind::Return) continue;
            if (++steps > 512 || !dis.reDecode(in, d, o)) return 0;
            if (in.isCall()) {
                if (!at.vec && in.hasTarget) through.push_back(in.target);
                done = true;
                break;
            }
            bool readVec = false, readRax = false, setVec = false, setRax = false;
            const bool zero = (d.mnemonic == ZYDIS_MNEMONIC_XORPS || d.mnemonic == ZYDIS_MNEMONIC_XORPD || d.mnemonic == ZYDIS_MNEMONIC_XOR) &&
                              o[1].type == ZYDIS_OPERAND_TYPE_REGISTER && o[0].reg.value == o[1].reg.value;
            for (int k = 0; k < d.operand_count; ++k) {
                const auto rax = [&](ZydisRegister r) { return ZydisRegisterGetLargestEnclosing(ZYDIS_MACHINE_MODE_LONG_64, r) == ZYDIS_REGISTER_RAX; };
                if (o[k].type == ZYDIS_OPERAND_TYPE_MEMORY) { readRax |= rax(o[k].mem.base) || rax(o[k].mem.index); continue; }
                if (o[k].type != ZYDIS_OPERAND_TYPE_REGISTER) continue;
                const bool read = !zero && (o[k].actions & ZYDIS_OPERAND_ACTION_MASK_READ), set = o[k].actions & ZYDIS_OPERAND_ACTION_MASK_WRITE;
                if (o[k].reg.value == ZYDIS_REGISTER_XMM0) { readVec |= read; setVec |= set; }
                else if (rax(o[k].reg.value)) { readRax |= read; setRax |= set; }
            }
            if (setRax && !at.rax) return 0;
            if (setVec) {
                if (!at.vec) {
                    u8 got = 0;
                    const int size = o[0].element_size / 8;
                    if ((d.mnemonic == ZYDIS_MNEMONIC_MOVD || d.mnemonic == ZYDIS_MNEMONIC_MOVQ) && o[1].type == ZYDIS_OPERAND_TYPE_REGISTER) got = o[1].size / 8 == 4 ? 4 : 8;
                    const bool convert = d.mnemonic == ZYDIS_MNEMONIC_CVTDQ2PS || d.mnemonic == ZYDIS_MNEMONIC_CVTDQ2PD || d.mnemonic == ZYDIS_MNEMONIC_CVTPS2PD || d.mnemonic == ZYDIS_MNEMONIC_CVTPD2PS;
                    if ((size == 4 || size == 8) && o[0].element_type == ZYDIS_ELEMENT_TYPE_FLOAT32 && (o[0].element_count == 1 || convert)) got = 4;
                    else if (size == 8 && o[0].element_type == ZYDIS_ELEMENT_TYPE_FLOAT64 && (o[0].element_count == 1 || convert)) got = 8;
                    const bool flips = d.mnemonic == ZYDIS_MNEMONIC_XORPS || d.mnemonic == ZYDIS_MNEMONIC_XORPD || d.mnemonic == ZYDIS_MNEMONIC_PXOR;
                    const bool keeps = d.mnemonic == ZYDIS_MNEMONIC_ANDPS || d.mnemonic == ZYDIS_MNEMONIC_ANDPD || d.mnemonic == ZYDIS_MNEMONIC_PAND;
                    if ((flips || keeps) && o[1].type == ZYDIS_OPERAND_TYPE_MEMORY && o[1].mem.base == ZYDIS_REGISTER_RIP) got = img.signLane(in.address + in.length + (u64)o[1].mem.disp.value, flips);
                    if (got > w && !readLater(at.block, i + 1)) w = got;
                    if (zero && !cleared) cleared = !readLater(at.block, i + 1);
                }
                done = true;
            }
            at.vec |= readVec;
            at.rax |= readRax;
        }
        if (!done && !at.vec && x.start == f.entry) given = true;
        if (!done) for (const VA p : x.preds) add(f.blockIndex(p), at.vec, at.rax);
    }
    return w ? w : cleared ? 8 : 0;
}

void Analyzer::findEmptyReturns(const std::vector<const Item*>& home) {
    FunctionMap& fns = prog_.functions();
    std::vector<char> used(fns.size(), 0);
    const auto use = [&](size_t i) { std::atomic_ref<char>(used[i]).store(1, std::memory_order_relaxed); };
    pool_.parallelWork(0, workers_.size(), 1, [&](size_t w, unsigned) { for (const VA va : workers_[w]->used) if (const size_t i = fns.indexOf(va); i != FunctionMap::kNone) use(i); });
    std::vector<std::vector<size_t>> behind(workers_.size());
    std::vector<std::span<const RaxWay>> ways(fns.size());
    pool_.parallelWork(0, fns.size(), 1024, [&](size_t i, unsigned w) {
        fns.ahead(i);
        if (home[i]) ways[i] = {workers_[home[i]->worker]->ways.data() + home[i]->ways, home[i]->waysCount};
        if (used[i] && fns.at(i).thunk && fns.at(i).jump().hasTarget)
            if (const size_t t = fns.indexOf(fns.at(i).jump().target); t != FunctionMap::kNone) behind[w].push_back(t);
    });
    for (const auto& list : behind) for (const size_t t : list) used[t] = 1;

    std::vector<char> bare(fns.size(), 0);
    const auto empty = [&](const RaxWay& w) {
        if (w.how & RaxWay::kNothing) return true;
        if (!w.callee) return false;
        const size_t t = fns.indexOf(w.callee);
        if (t == FunctionMap::kNone) return prog_.importReturn(w.callee) != 0;
        return bare[t] && (fns.at(t).clobbers & 1 || !(w.how & RaxWay::kBehind));
    };
    const auto isBare = [&](size_t i) {
        const Function& f = fns.at(i);
        return f.slot ? prog_.importReturn(f.slot) != 0 : !ways[i].empty() && std::all_of(ways[i].begin(), ways[i].end(), empty);
    };
    std::vector<std::vector<Links::Link>> parts(workers_.size());
    std::vector<char> first(fns.size(), 0);
    pool_.parallelWork(0, fns.size(), 1024, [&](size_t i, unsigned w) {
        first[i] = isBare(i);
        for (const RaxWay& x : ways[i])
            if (const size_t t = x.callee ? fns.indexOf(x.callee) : FunctionMap::kNone; t != FunctionMap::kNone) parts[w].push_back({(u32)t, (u32)i, 0, false});
    });
    const Links links(fns.size(), parts, pool_);
    std::vector<u32> todo;
    for (u32 i = 0; i < first.size(); ++i) if (first[i]) { bare[i] = 1; todo.push_back(i); }
    while (!todo.empty()) {
        const u32 t = todo.back();
        todo.pop_back();
        for (const Links::End& l : links.to(t)) if (!bare[l.from] && isBare(l.from)) { bare[l.from] = 1; todo.push_back(l.from); }
    }
    pool_.parallelWork(0, fns.size(), 1024, [&](size_t i, unsigned) {
        fns.ahead(i);
        Function& f = fns.at(i);
        f.bareRax = bare[i] != 0;
        f.emptyRax = f.bareRax || atExit_.count(f.entry) || (!f.slot && !used[i] && leavesNothing(ways[i], empty));
    });

    if (!prog_.image()->is64()) return;
    std::vector<std::vector<Links::Link>> passed(workers_.size());
    pool_.parallelWork(0, fns.size(), 1024, [&](size_t i, unsigned w) {
        Function& f = fns.at(i);
        std::vector<VA> through;
        bool given = false;
        f.floatRet = floatReturn(*prog_.image(), f, workers_[w]->dis, through, given);
        if (given && f.floatRet && (prog_.image()->isUnix() || !(f.argMask & 1))) f.argMask |= 0x100;
        const char kind = f.slot ? prog_.importReturn(f.slot) : 0;
        if (kind == 'f' || kind == 'd') f.floatRet = kind == 'f' ? 4 : 8;
        if (f.thunk && f.jump().hasTarget) through.push_back(f.jump().target);
        if (f.floatRet) return;
        for (const VA va : through) if (const size_t t = fns.indexOf(va); t != FunctionMap::kNone && t != i) passed[w].push_back({(u32)t, (u32)i, 0, false});
    });
    const Links up(fns.size(), passed, pool_);
    for (const u8 w : {u8(8), u8(4)}) {
        for (u32 i = 0; i < fns.size(); ++i) if (fns.at(i).floatRet == w) todo.push_back(i);
        while (!todo.empty()) {
            const u32 t = todo.back();
            todo.pop_back();
            for (const Links::End& l : up.to(t)) if (Function& f = fns.at(l.from); !f.floatRet) { f.floatRet = w; todo.push_back(l.from); }
        }
    }
}

static void sortKeys(u64* keys, u64* spare, size_t n) {
    if (n < 64) { std::sort(keys, keys + n); return; }
    constexpr int kBits = 11, kPasses = 6;
    constexpr size_t kSize = size_t(1) << kBits;
    u32 count[kPasses][kSize] = {};
    u64 any = 0, all = ~0ull;
    for (size_t i = 0; i < n; ++i) { any |= keys[i]; all &= keys[i]; }
    const u64 differs = any & ~all;
    for (size_t i = 0; i < n; ++i) for (int p = 0; p < kPasses; ++p) ++count[p][keys[i] >> (p * kBits) & (kSize - 1)];
    u64 *from = keys, *to = spare;
    for (int p = 0; p < kPasses; ++p) {
        if (!(differs >> (p * kBits) & (kSize - 1))) continue;
        u32 at = 0;
        for (u32& c : count[p]) at += std::exchange(c, at);
        for (size_t i = 0; i < n; ++i) to[count[p][from[i] >> (p * kBits) & (kSize - 1)]++] = from[i];
        std::swap(from, to);
    }
    if (from != keys) std::copy_n(from, n, keys);
}

template <class T, class Key, class Make>
static RawVector<T> collect(const std::vector<const std::vector<T>*>& parts, u32 T::* place, u64 span, ThreadPool& pool, Key&& keyOf, Make&& make) {
    constexpr size_t kBuckets = 2048;
    const u32 width = static_cast<u32>(span / kBuckets + 1);
    std::vector<std::vector<size_t>> at(parts.size());
    pool.parallelWork(0, parts.size(), 1, [&](size_t p, unsigned) {
        std::vector<size_t> n(kBuckets + 1, 0);
        for (const T& x : *parts[p]) ++n[std::min<size_t>(x.*place / width, kBuckets)];
        at[p] = std::move(n);
    });
    std::vector<size_t> start(kBuckets + 1, 0);
    size_t n = 0;
    for (size_t b = 0; b < kBuckets; ++b) {
        start[b] = n;
        for (auto& a : at) n += std::exchange(a[b], n);
    }
    start[kBuckets] = n;
    RawVector<u64> all(n);
    pool.parallelWork(0, parts.size(), 1, [&](size_t p, unsigned) {
        for (const T& x : *parts[p]) if (const size_t b = x.*place / width; b < kBuckets) all[at[p][b]++] = keyOf(x, x.*place - static_cast<u32>(b) * width);
    });
    std::vector<size_t> kept(kBuckets + 1, 0);
    std::vector<std::vector<u64>> spare(pool.size());
    pool.parallelWork(0, kBuckets, 8, [&](size_t b, unsigned w) {
        u64* const from = all.data() + start[b];
        const size_t count = start[b + 1] - start[b];
        if (spare[w].size() < count) spare[w].resize(count + count / 2);
        sortKeys(from, spare[w].data(), count);
        kept[b + 1] = make(from, from + count, static_cast<T*>(nullptr), 0u);
    });
    for (size_t b = 0; b < kBuckets; ++b) kept[b + 1] += kept[b];
    RawVector<T> out(kept[kBuckets]);
    pool.parallelWork(0, kBuckets, 8, [&](size_t b, unsigned) { make(all.data() + start[b], all.data() + start[b + 1], out.data() + kept[b], static_cast<u32>(b) * width); });
    return out;
}

void Analyzer::keepRefs() {
    const u64 size = prog_.image()->imageSize();
    std::vector<const std::vector<XrefRec>*> xrefs;
    std::vector<const std::vector<DataItem>*> data;
    std::vector<Image::Based> based;
    for (auto& w : workers_) { xrefs.push_back(&w->xrefs); data.push_back(&w->data); based.insert(based.end(), w->based.begin(), w->based.end()); }
    std::sort(based.begin(), based.end(), [](const Image::Based& a, const Image::Based& b) { return a.at < b.at; });
    based.erase(std::unique(based.begin(), based.end(), [](const Image::Based& a, const Image::Based& b) { return a.at == b.at; }), based.end());
    prog_.image()->setBased(std::move(based));
    prog_.setXrefs(collect<XrefRec>(xrefs, &XrefRec::to, size, pool_, [](const XrefRec& x, u32 at) { return static_cast<u64>(at) << 40 | static_cast<u64>(x.from) << 8 | static_cast<u64>(x.kind); },
        [](const u64* k, const u64* end, XrefRec* to, u32 base) {
            size_t n = 0;
            for (const u64* x = k; x != end; ++x) {
                if (x != k && *x == x[-1]) continue;
                if (to) to[n] = {base + static_cast<u32>(*x >> 40), static_cast<u32>(*x >> 8), static_cast<XrefKind>(*x & 0xFF)};
                ++n;
            }
            return n;
        }));
    prog_.setDataItems(collect<DataItem>(data, &DataItem::rva, size, pool_, [](const DataItem& d, u32 at) { return static_cast<u64>(at) << 8 | d.access; },
        [](const u64* k, const u64* end, DataItem* to, u32 base) {
            size_t n = 0;
            for (const u64* x = k; x != end; ++x) {
                const bool more = x != k && *x >> 8 == x[-1] >> 8;
                if (to && !more) to[n] = {base + static_cast<u32>(*x >> 8), static_cast<u8>(*x)};
                if (to && more) to[n - 1].access |= static_cast<u8>(*x);
                n += !more;
            }
            return n;
        }));
}

void Analyzer::label(Function& fn, size_t symbol) const {
    const Image& img = *prog_.image();
    const auto& refs = prog_.xrefs();
    if (fn.blocks.empty()) return;
    const auto from = [&](auto it, u32 rva) { return std::lower_bound(it, refs.end(), rva, [](const XrefRec& x, u32 v) { return x.to < v; }); };
    auto ref = from(refs.begin(), static_cast<u32>(img.vaToRVA(fn.blocks[0].start)));
    u32 labels = 0;
    for (BasicBlock& b : fn.blocks) {
        const u32 rva = static_cast<u32>(img.vaToRVA(b.start));
        if (!b.label && b.start != fn.entry) {
            for (int k = 0; k < 16 && ref != refs.end() && ref->to < rva; ++k) ++ref;
            if (ref != refs.end() && ref->to < rva) ref = from(ref, rva);
            if (symbol < img.symbolCount() && img.symbolRva(symbol) < rva) symbol = img.symbolFrom(rva);
            b.label = (ref != refs.end() && ref->to == rva) || (symbol < img.symbolCount() && img.symbolRva(symbol) == rva);
        }
        b.labels = labels;
        labels += b.label;
    }
}

void Analyzer::discover(std::vector<VA> batch, Items& items, AnalyzerStats& stats, bool again) {
    const Image& img = *prog_.image();
    bool pointersDone = again, piecesDone = again, gapsDone = again && img.format() != Format::Elf, cleaned = false;
    size_t gapFound = ~size_t(0), between = 0;
    const auto know = [&](const std::vector<VA>& more) { for (VA va : more) known_.add(va); };
    const auto cleanups = [&] {
        const size_t n = std::exchange(spread_, true) ? 0 : cleanups_.size(), step = 1024;
        std::vector<std::vector<VA>> more((n + step - 1) / step);
        pool_.parallelWork(0, more.size(), 1, [&](size_t part, unsigned w) {
            const Disassembler& dis = workers_[w]->dis;
            for (size_t i = part * step; i < std::min(n, (part + 1) * step); ++i) {
                Instruction in;
                VA va = cleanups_[i];
                for (int k = 0; k < 16 && dis.decode(va, img.ptrFromVA(va), static_cast<size_t>(std::min<u64>(15, img.imageSize() - img.vaToRVA(va))), in); ++k, va = in.fallthrough()) {
                    if (in.isUncondJump() && in.hasTarget && img.isExecutableVA(in.target) && (in.target < cleanups_[i] || in.target > va)) more[part].push_back(in.target);
                    if (in.isUncondJump() || in.isCondJump() || in.flow == FlowKind::Return || in.flow == FlowKind::Interrupt) break;
                }
            }
        });
        for (const auto& m : more) cleanups_.insert(cleanups_.end(), m.begin(), m.end());
        for (VA va : cleanups_) if (!prog_.isCodeByte(va) && known_.add(va)) batch.push_back(va);
        cleaned = true;
    };
    const auto gaps = [&] {
        batch = gapSeeds(!std::exchange(gapsDone, true));
        know(batch);
        gapFound = batch.size();
        between += batch.size();
        if (batch.empty() || img.format() != Format::Elf) VELOCITY_DISM_INFO("%zu more functions found between others", std::exchange(between, 0));
    };
    if (again && batch.empty()) cleanups();
    if (again && batch.empty()) gaps();
    while (!batch.empty()) {
        ++stats.rounds;
        made_.insert(made_.end(), batch.begin(), batch.end());
        FunctionMap::Entry* made = prog_.functions().grow(batch.size());
        std::vector<Item> list(batch.size());
        pool_.parallelWork(0, batch.size(), std::clamp<size_t>(batch.size() / (stats.threads * 32), 1, 128), [&](size_t i, unsigned w) {
            list[i] = analyzeOne(FunctionMap::make(made + i, batch[i]), *workers_[w]);
        });
        prog_.functions().made();
        batch.clear();
        for (const Item& it : list)
            for (u32 k = 0; k < it.freshCount; ++k)
                if (const VA c = workers_[it.worker]->fresh[it.fresh + k]; known_.add(c)) batch.push_back(c);
        items.emplace_back(made, std::move(list));

        if (batch.empty() && !cleaned) cleanups();
        if (batch.empty() && !pointersDone) {
            pointersDone = true;
            batch = pointerSeeds(items);
            know(batch);
            VELOCITY_DISM_INFO("%zu more functions found through pointers", batch.size());
        }
        if (batch.empty() && pointersDone && !std::exchange(piecesDone, true)) {
            for (const auto& [from, to] : img.pieces()) if (const VA va = img.rvaToVA(from); !prog_.isCodeByte(va) && !known_.has(va)) batch.push_back(va);
            know(batch);
            if (!batch.empty()) VELOCITY_DISM_INFO("%zu parts that nothing jumps to", batch.size());
        }
        if (batch.empty() && pointersDone && gapFound >= (img.format() == Format::Elf ? 1u : 10u)) gaps();
    }
}

AnalyzerStats Analyzer::run() {
    using clock = std::chrono::steady_clock;
    const auto t0 = clock::now();
    const Image& img = *prog_.image();

    AnalyzerStats stats;
    stats.threads = pool_.size();

    reach_ = img.imageSize();
    Later<Seeds> seeds(pool_, [&] { return startSeeds(); });
    RttiSearch search(img, pool_);
    Later<Rtti> rtti(pool_, [&] { return search.names(); });

    std::vector<std::pair<u64, u64>> spans;
    for (const Section& s : img.sections()) spans.push_back({s.rva, s.rva + (u64)(s.virtualSize ? s.virtualSize : s.rawSize)});
    std::sort(spans.begin(), spans.end());
    for (size_t i = 1; i < spans.size(); ++i) apart_ = apart_ && spans[i - 1].second <= spans[i].first;
    known_.reset(img.imageBase(), reach_);
    touched_.reset(reach_ / 64 + 1);

    {
        std::vector<u32> cleanups;
        prog_.setGuards(findGuards(img, pool_, cleanups));
        for (const u32 r : cleanups) cleanups_.push_back(img.rvaToVA(r));
    }
    std::vector<VA> batch = collectSeeds(seeds.get(), search.callees());
    guardRanges();
    if (img.format() == Format::PE && img.is64()) for (const auto& i : img.imports()) if (i.name == "_local_unwind") leaver_ = i.iatVA;
    dead_.reset(img.imageBase(), reach_);
    deadPages_.assign((reach_ >> 18) + 1, 0);
    for (const auto& i : img.imports()) {
        if (prog_.neverReturns(i.iatVA)) deadSlots_.insert(i.iatVA);
        if (img.format() != Format::PE) continue;
        if (i.name == "RaiseException") throwSlots_.insert(i.iatVA);
        if (i.name == "GetCurrentProcess") selfSlots_.insert(i.iatVA);
        if (i.name == "TerminateProcess") endSlots_.insert(i.iatVA);
    }
    for (VA va : batch) known_.add(va);
    VELOCITY_DISM_INFO("seeded %zu functions, analyzing on %u threads", batch.size(), stats.threads);

    prog_.addArenas(pool_.size());
    workers_.resize(pool_.size());
    pool_.parallelWork(0, workers_.size(), 1, [&](size_t i, unsigned) {
        workers_[i] = std::make_unique<Worker>(img.bitness(), abiOf(img), prog_.arena(i), img.sections().size(), static_cast<u32>(i));
    });
    prog_.clearCodeMap();

    Items items;
    peek(batch, items);
    discover(std::move(batch), items, stats, false);

    FunctionMap& fns = prog_.functions();
    settle(items);
    findThrows();
    settleGuards();
    findNoReturn({}, 0, items);
    settled_ = true;
    for (int round = 0; round < 8; ++round) {
        std::vector<u32> again = stale(round < 4, items);

        if (again.empty()) break;
        const size_t known = fns.size();
        std::vector<VA> changed;
        for (const u32 i : again) changed.push_back(fns.at(i).entry);
        made_.clear();
        auto more = rebuild(again, items);
        discover(std::move(more), items, stats, true);
        settle(items);
        settleGuards();
        changed.insert(changed.end(), made_.begin(), made_.end());
        again.clear();
        for (const VA va : changed) if (const size_t i = fns.indexOf(va); i != FunctionMap::kNone) again.push_back(static_cast<u32>(i));
        const bool news = findNoReturn(again, known, items);
        if (!news && fns.size() == known) break;
    }
    {
        Later<void> done(pool_, [&] { prog_.setRtti(rtti.get()); });
        Later<void> passed(pool_, [&] {
            if (!img.is64()) return;
            Tails all;
            for (const auto& w : workers_) all.insert(all.end(), w->tails.begin(), w->tails.end());
            passStackArgs(std::move(all));
        });
        keepRefs();
        done.get();
        passed.get();
    }
    stats.classes = prog_.rtti().classes;
    if (stats.classes) VELOCITY_DISM_INFO("%zu classes and %zu vftables from RTTI", stats.classes, prog_.rtti().tables);
    const std::vector<const Item*> home = itemsOf(items);
    spreadFacts(home);
    findHanded();
    findExits(home);
    findEmptyReturns(home);
    if (img.is64() && !img.isUnix())
        for (const Guarded& g : prog_.guards())
            for (const Guard& t : g.tries)
                if (const size_t i = t.funclet && t.handler ? fns.indexOf(img.rvaToVA(t.handler)) : FunctionMap::kNone; i != FunctionMap::kNone) fns.at(i).funclet = true;
    if (!img.is64()) countStackArgs();

    auto names = runtimeNames(prog_, pool_);
    for (size_t i = 0; i < throws_.size(); ++i) names.push_back({static_cast<u32>(img.vaToRVA(throws_[i])), i ? "_CxxThrowException_" + std::to_string(i - 1) : "_CxxThrowException"});
    for (size_t i = 0; i < exits_.size(); ++i) names.push_back({static_cast<u32>(img.vaToRVA(exits_[i])), i ? "atexit_" + std::to_string(i - 1) : "atexit"});
    prog_.image()->addSymbols(names, false);
    std::atomic<size_t> instructions{0}, blocks{0};
    constexpr size_t kStep = 2048;
    pool_.parallelWork(0, (fns.size() + kStep - 1) / kStep, 1, [&](size_t part, unsigned) {
        size_t count = 0, all = 0, s = img.symbolFrom(static_cast<u32>(img.vaToRVA(fns.at(part * kStep).entry)));
        for (size_t i = part * kStep; i < std::min(fns.size(), (part + 1) * kStep); ++i) {
            fns.ahead(i);
            Function& fn = fns.at(i);
            const u32 rva = static_cast<u32>(img.vaToRVA(fn.entry));
            while (s < img.symbolCount() && img.symbolRva(s) < rva) ++s;
            const bool named = s < img.symbolCount() && img.symbolRva(s) == rva;
            if (fn.name.empty()) fn.name = named ? prog_.fullName(fn.entry) : prog_.unnamed(fn.entry);
            label(fn, s);
            count += fn.insns.size();
            all += fn.blocks.size();
        }
        instructions.fetch_add(count, std::memory_order_relaxed);
        blocks.fetch_add(all, std::memory_order_relaxed);
    });
    stats.functions = fns.size();
    stats.instructions = instructions;
    stats.basicBlocks = blocks;
    for (auto& w : workers_) pool_.submit([old = std::shared_ptr<Worker>(std::move(w))]() mutable { old.reset(); });
    workers_.clear();

    stats.seconds = std::chrono::duration<double>(clock::now() - t0).count();
    return stats;
}

}
