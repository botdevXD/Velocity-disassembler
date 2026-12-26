#include "decompiler/Flow.h"
#include <algorithm>
#include <bit>
#include <climits>
#include <queue>
#include <span>

using namespace velocity_dism::ir;

namespace velocity_dism::decomp {

namespace {

constexpr int kNone = -1, kMany = -2;
constexpr size_t kFew = 8;
constexpr i64 kFar = INT64_MAX, kAnywhere = INT64_MIN, kSlots = 1ll << 40, kFrame = 1ll << 30;

enum class NK : u8 { Const, Sp, Leaf, Un, Bin, Cast, Insert, Flags, Cond, Select, Pick };

struct Node {
    NK   k = NK::Leaf;
    u8   w = 8, op = 0;
    bool sgn = false, addr = false, mixed = false, moves = false, system = false;
    int  a = -1, b = -1, c = -1;
    u64  imm = 0;
    u8   mix = 0;
    int  root = kNone;
    int  size = 1;
    i64  sp = kFar, slot = kFar;
    bool same(const Node& o) const { return k == o.k && w == o.w && op == o.op && sgn == o.sgn && addr == o.addr && a == o.a && b == o.b && c == o.c && imm == o.imm; }
    u64 hash() const {
        u64 h = (u64)k | (u64)w << 8 | (u64)op << 16 | (u64)sgn << 24 | (u64)addr << 25;
        for (const u64 x : {(u64)(u32)a, (u64)(u32)b, (u64)(u32)c, imm}) h = (h ^ x) * 0x9E3779B97F4A7C15ull, h ^= h >> 29;
        return h;
    }
};

u64 cut(u64 v, int w) { return v & maskOf(w); }

std::optional<u64> work(Op op, u64 x, u64 y, int w, int from) {
    if (isCompare(op)) {
        x = cut(x, from); y = cut(y, from);
        const i64 p = signedOf(x, from), q = signedOf(y, from);
        switch (op) {
            case Op::Eq: return x == y;   case Op::Ne: return x != y;
            case Op::Ult: return x < y;   case Op::Ule: return x <= y;
            case Op::Ugt: return x > y;   case Op::Uge: return x >= y;
            case Op::Slt: return p < q;   case Op::Sle: return p <= q;
            case Op::Sgt: return p > q;   default: return p >= q;
        }
    }
    const unsigned sh = (unsigned)(y & (w == 8 ? 63 : 31)), bits = (unsigned)w * 8;
    x = cut(x, w);
    switch (op) {
        case Op::Add: return cut(x + y, w);
        case Op::Sub: return cut(x - y, w);
        case Op::Mul: return cut(x * y, w);
        case Op::And: return x & cut(y, w);
        case Op::Or:  return x | cut(y, w);
        case Op::Xor: return x ^ cut(y, w);
        case Op::Shl: return cut(x << sh, w);
        case Op::Shr: return x >> sh;
        case Op::Sar: return cut((u64)(signedOf(x, w) >> sh), w);
        case Op::Rol: case Op::Ror: {
            const unsigned by = sh % bits, left = op == Op::Rol ? by : (bits - by) % bits;
            return left ? cut(x << left | x >> (bits - left), w) : x;
        }
        case Op::UDiv: if (!cut(y, w)) return std::nullopt; return x / cut(y, w);
        case Op::UMod: if (!cut(y, w)) return std::nullopt; return x % cut(y, w);
        case Op::LAnd: return x && y;
        case Op::LOr:  return x || y;
        default: return std::nullopt;
    }
}

std::optional<bool> holds(CC cc, FK fk, u64 a, u64 b, u64 c, int w) {
    a = cut(a, w); b = cut(b, w);
    const u64 top = 1ull << (w * 8 - 1);
    u64 r = 0;
    bool cf = false, of = false;
    switch (fk) {
        case FK::Cmp: r = cut(a - b, w); cf = a < b; of = ((a ^ b) & (a ^ r) & top) != 0; break;
        case FK::Add: r = cut(a + b, w); cf = r < a; of = (~(a ^ b) & (a ^ r) & top) != 0; break;
        case FK::Test: r = a & b; break;
        case FK::Res: if (cc == CC::B || cc == CC::NB || cc == CC::BE || cc == CC::NBE || cc == CC::O || cc == CC::NO || cc == CC::L || cc == CC::NL || cc == CC::LE || cc == CC::NLE) return std::nullopt; r = a; break;
        case FK::Bit: if (cc != CC::B && cc != CC::NB) return std::nullopt; return (a != 0) == (cc == CC::B);
        case FK::Borrow: r = cut(a - b - c, w); cf = a < b || (a == b && c); of = ((a ^ b) & (a ^ r) & top) != 0; break;
        default: return std::nullopt;
    }
    const bool z = !r, s = (r & top) != 0, p = std::popcount((u8)r) % 2 == 0;
    switch (cc) {
        case CC::O: return of;       case CC::NO: return !of;
        case CC::B: return cf;       case CC::NB: return !cf;
        case CC::Z: return z;        case CC::NZ: return !z;
        case CC::BE: return cf || z; case CC::NBE: return !cf && !z;
        case CC::S: return s;        case CC::NS: return !s;
        case CC::P: return p;        case CC::NP: return !p;
        case CC::L: return s != of;  case CC::NL: return s == of;
        case CC::LE: return z || s != of;
        default: return !z && s == of;
    }
}

u64 inverse(u64 odd) {
    u64 x = odd;
    for (int i = 0; i < 6; ++i) x *= 2 - odd * x;
    return x;
}

bool impossible(const ZydisDecodedInstruction& d, const ZydisDecodedOperand* o, bool x64, bool posix) {
    switch (d.mnemonic) {
        case ZYDIS_MNEMONIC_IN: case ZYDIS_MNEMONIC_OUT: case ZYDIS_MNEMONIC_INSB: case ZYDIS_MNEMONIC_INSW: case ZYDIS_MNEMONIC_INSD:
        case ZYDIS_MNEMONIC_OUTSB: case ZYDIS_MNEMONIC_OUTSW: case ZYDIS_MNEMONIC_OUTSD: case ZYDIS_MNEMONIC_CLI:
        case ZYDIS_MNEMONIC_STI: case ZYDIS_MNEMONIC_IRET: case ZYDIS_MNEMONIC_IRETD: case ZYDIS_MNEMONIC_IRETQ: case ZYDIS_MNEMONIC_ENTER:
        case ZYDIS_MNEMONIC_XLAT: case ZYDIS_MNEMONIC_LOOP: case ZYDIS_MNEMONIC_LOOPE: case ZYDIS_MNEMONIC_LOOPNE: case ZYDIS_MNEMONIC_JCXZ:
        case ZYDIS_MNEMONIC_JECXZ: case ZYDIS_MNEMONIC_JRCXZ: case ZYDIS_MNEMONIC_CMC:
        case ZYDIS_MNEMONIC_SALC: case ZYDIS_MNEMONIC_INTO: case ZYDIS_MNEMONIC_LDS: case ZYDIS_MNEMONIC_LES:
        case ZYDIS_MNEMONIC_LSS: case ZYDIS_MNEMONIC_LFS: case ZYDIS_MNEMONIC_LGS: case ZYDIS_MNEMONIC_ARPL: case ZYDIS_MNEMONIC_BOUND:
        case ZYDIS_MNEMONIC_DAA: case ZYDIS_MNEMONIC_DAS: case ZYDIS_MNEMONIC_AAA: case ZYDIS_MNEMONIC_AAS: case ZYDIS_MNEMONIC_AAM: case ZYDIS_MNEMONIC_AAD:
        case ZYDIS_MNEMONIC_WRMSR: case ZYDIS_MNEMONIC_RDMSR: case ZYDIS_MNEMONIC_INVD: case ZYDIS_MNEMONIC_WBINVD: case ZYDIS_MNEMONIC_SYSRET: case ZYDIS_MNEMONIC_SYSEXIT:
            return true;
        case ZYDIS_MNEMONIC_LODSB: case ZYDIS_MNEMONIC_LODSW: case ZYDIS_MNEMONIC_LODSD: case ZYDIS_MNEMONIC_LODSQ:
        case ZYDIS_MNEMONIC_SCASB: case ZYDIS_MNEMONIC_SCASW: case ZYDIS_MNEMONIC_SCASD: case ZYDIS_MNEMONIC_SCASQ:
        case ZYDIS_MNEMONIC_CMPSB: case ZYDIS_MNEMONIC_CMPSW: case ZYDIS_MNEMONIC_CMPSQ:
            return !(d.attributes & (ZYDIS_ATTRIB_HAS_REP | ZYDIS_ATTRIB_HAS_REPE | ZYDIS_ATTRIB_HAS_REPNE));
        case ZYDIS_MNEMONIC_INT: return o[0].type == ZYDIS_OPERAND_TYPE_IMMEDIATE && o[0].imm.value.u != 1 && o[0].imm.value.u != 3 && o[0].imm.value.u != 0x29 && o[0].imm.value.u != 0x2C && o[0].imm.value.u != 0x2D && o[0].imm.value.u != 0x2E && o[0].imm.value.u != 0x80;
        case ZYDIS_MNEMONIC_ADD: if (d.opcode == 0 && d.length == 2 && d.raw.modrm.mod == 0 && !d.raw.modrm.reg && !d.raw.modrm.rm) return true; break;
        case ZYDIS_MNEMONIC_NOP: return false;
        default: break;
    }
    if (d.meta.branch_type == ZYDIS_BRANCH_TYPE_FAR) return true;
    if (x64 && !posix && d.meta.category == ZYDIS_CATEGORY_X87_ALU) return true;
    if (x64 && (d.attributes & (ZYDIS_ATTRIB_HAS_SEGMENT_CS | ZYDIS_ATTRIB_HAS_SEGMENT_SS | ZYDIS_ATTRIB_HAS_SEGMENT_DS | ZYDIS_ATTRIB_HAS_SEGMENT_ES))) return true;
    for (int i = 0; i < d.operand_count_visible; ++i) {
        if (o[i].type != ZYDIS_OPERAND_TYPE_REGISTER) continue;
        const ZydisRegister g = o[i].reg.value;
        if (g == ZYDIS_REGISTER_SP || g == ZYDIS_REGISTER_SPL || (x64 && g == ZYDIS_REGISTER_ESP)) return true;
        const bool writes = (o[i].actions & ZYDIS_OPERAND_ACTION_MASK_WRITE) != 0;
        if (writes && ZydisRegisterGetClass(g) == ZYDIS_REGCLASS_SEGMENT) return true;
        if (writes && (g == ZYDIS_REGISTER_RSP || g == ZYDIS_REGISTER_ESP) && d.mnemonic != ZYDIS_MNEMONIC_ADD && d.mnemonic != ZYDIS_MNEMONIC_SUB && d.mnemonic != ZYDIS_MNEMONIC_AND &&
            d.mnemonic != ZYDIS_MNEMONIC_LEA && d.mnemonic != ZYDIS_MNEMONIC_MOV && d.mnemonic != ZYDIS_MNEMONIC_POP && d.mnemonic != ZYDIS_MNEMONIC_XCHG && d.mnemonic != ZYDIS_MNEMONIC_XOR) return true;
    }
    return false;
}

struct Range {
    i64 low = INT64_MIN, high = INT64_MAX;
    u64 from = 0, to = ~0ull;
    bool operator==(const Range&) const = default;
    static Range whole(int w) { return {signedOf(1ull << (w * 8 - 1), w), (i64)(maskOf(w) >> 1), 0, maskOf(w)}; }
    bool empty() const { return low > high || from > to; }
    void agree(int w) {
        const u64 top = maskOf(w) >> 1;
        for (int i = 0; i < 2 && !empty(); ++i) {
            if (low >= 0) { from = std::max(from, (u64)low); to = std::min(to, (u64)high); }
            else if (high < 0) { from = std::max(from, cut((u64)low, w)); to = std::min(to, cut((u64)high, w)); }
            if (empty()) return;
            if (to <= top) { low = std::max(low, (i64)from); high = std::min(high, (i64)to); }
            else if (from > top) { low = std::max(low, signedOf(from, w)); high = std::min(high, signedOf(to, w)); }
        }
    }
    void hull(const Range& o) { low = std::min(low, o.low); high = std::max(high, o.high); from = std::min(from, o.from); to = std::max(to, o.to); }
};

struct Fact {
    int node = -1, n = 0;
    u64 v[kFew] = {};
    Range span;
    bool operator==(const Fact& o) const { return node == o.node && n == o.n && std::equal(v, v + n, o.v) && (n || span == o.span); }
    Range reach(int w) const {
        if (!n) return span;
        Range r{INT64_MAX, INT64_MIN, ~0ull, 0};
        for (int i = 0; i < n; ++i) r.hull({signedOf(v[i], w), signedOf(v[i], w), cut(v[i], w), cut(v[i], w)});
        return r;
    }
};

struct Known {
    int r[17];
    std::vector<std::pair<i64, int>> m;
    std::vector<Fact> facts;
    Known() { std::fill(std::begin(r), std::end(r), -1); }
    auto find(i64 key) { return std::lower_bound(m.begin(), m.end(), key, [](const auto& x, i64 k) { return x.first < k; }); }
    int get(i64 key) {
        if (key < 16) return r[key];
        if (key == kFlags) return r[16];
        const auto it = find(key);
        return it != m.end() && it->first == key ? it->second : -1;
    }
    void set(i64 key, int n) {
        if (key < 16) { r[key] = n; return; }
        if (key == kFlags) { r[16] = n; return; }
        const auto it = find(key);
        const bool has = it != m.end() && it->first == key;
        if (n < 0) { if (has) m.erase(it); }
        else if (has) it->second = n;
        else m.insert(it, {key, n});
    }
    void drop(i64 from, i64 to) {
        const auto lo = find(from), hi = find(to);
        m.erase(lo, hi);
    }
};

}

struct Flow::Untangler {
    Flow& f;
    const int ptr;
    std::vector<Node> pool;
    std::vector<int> table;
    std::unordered_map<u64, int> leaves;
    std::vector<Known> in;
    std::vector<char> seen;
    std::vector<int> choice;
    std::vector<u64> value;
    std::vector<u32> stamp;
    std::vector<int> swapped;
    std::vector<std::map<int, u64>> lists;
    std::map<std::map<int, u64>, int> listIds;
    u32 now = 0;
    u64 place = 0;
    Known* cur = nullptr;
    const Stmt* st = nullptr;
    i64 lent = kFar;
    std::vector<std::pair<i64, i64>> kept;
    std::set<i64> keys, open, folded;
    std::map<i64, std::pair<const Stmt*, int>> wrote;
    std::set<const Stmt*> echoed;
    int turn = 0;
    std::vector<char> wide;
    std::vector<u32> live;
    std::vector<char> junk, based, odd;
    std::vector<u8> passed, passing;
    i64 steady = kFar;
    std::vector<u32> spans, oddAt;
    bool strict = false;
    std::set<int> blamed, pardoned;
    std::set<std::pair<int, int>> severed;
    bool restart = false;
    int tested = -1;

    explicit Untangler(Flow& flow) : f(flow), ptr(flow.ptr), table(1 << 12, -1), place(flow.prog.image()->imageBase()) {}

    struct Same { int node = -1, as = -1; u64 v = 0; };

    static u8 mixOf(Op op, u64 v, int w) {
        const bool wild = noisy(v, w) || noisy(0 - v & maskOf(w), w) || (w == 2 && std::popcount(cut(v, 2)) > 3);
        return op == Op::Mul && wild ? 2 : op == Op::Xor && wild ? 4 : (op == Op::Add || op == Op::Sub) && wild ? 8 : 0;
    }
    static bool heavy(u8 mix) { return std::popcount((u8)(mix & 7)) > 1 || ((mix & 3) && (mix & 8)); }

    int add(Node n) {
        if ((pool.size() + 1) * 2 > table.size()) {
            table.assign(table.size() * 2, -1);
            for (int i = 0; i < (int)pool.size(); ++i) {
                size_t h = pool[i].hash() & (table.size() - 1);
                while (table[h] >= 0) h = (h + 1) & (table.size() - 1);
                table[h] = i;
            }
        }
        size_t h = n.hash() & (table.size() - 1);
        for (; table[h] >= 0; h = (h + 1) & (table.size() - 1)) if (pool[table[h]].same(n)) return table[h];
        const int id = (int)pool.size();
        table[h] = id;
        n.moves = n.k == NK::Const && n.addr;
        if (n.k == NK::Leaf || n.k == NK::Sp) n.root = id;
        else if (n.k != NK::Const) {
            n.root = kNone;
            n.size = 1;
            for (const int x : {n.a, n.b, n.c}) {
                if (x < 0) continue;
                const Node& p = pool[x];
                n.root = p.root == kNone ? n.root : n.root == kNone || n.root == p.root ? p.root : kMany;
                n.size += p.size;
                n.sp = std::min(n.sp, p.sp);
                n.mixed |= p.mixed;
                n.mix |= p.mix;
                n.moves |= p.moves;
                n.system |= p.system;
            }
            if (n.k == NK::Bin) {
                const Op op = (Op)n.op;
                n.mixed |= (op == Op::Shl || op == Op::Shr) && pool[n.a].k == NK::Const && !pool[n.a].addr && noisy(pool[n.a].imm, n.w);
                n.mixed |= op == Op::Rol || op == Op::Ror || (op == Op::Mul && pool[n.b].k == NK::Const && (pool[n.b].imm & 1) && pool[n.b].imm > 0x7F) ||
                           (op == Op::Xor && pool[n.b].k == NK::Const && std::popcount(pool[n.b].imm) > 4 && std::popcount(pool[n.b].imm) < n.w * 8 - 4);
                if (op == Op::Rol || op == Op::Ror || ((op == Op::Shl || op == Op::Shr) && pool[n.a].k == NK::Const && noisy(pool[n.a].imm, n.w))) n.mix |= 1;
                if (pool[n.b].k == NK::Const && !pool[n.b].addr) n.mix |= mixOf(op, pool[n.b].imm, n.w);
                if (isCompare(op)) n.sp = kFar;
            }
            if (n.k == NK::Cond || n.k == NK::Flags) n.sp = kFar;
        }
        pool.push_back(n);
        value.push_back(0);
        stamp.push_back(0);
        swapped.push_back(-1);
        if (n.k != NK::Const && n.k != NK::Flags && (n.root == kMany || !choices(n.root)) && choices(id)) pool[id].root = id;
        return id;
    }

    int choices(int id) const {
        if (id < 0) return 0;
        const Node& n = pool[id];
        if (n.k == NK::Pick || (n.k == NK::Leaf && n.op)) return 0;
        if (n.k == NK::Cond || (n.k == NK::Bin && isCompare((Op)n.op))) return n.root == kMany ? 2 : 0;
        if (n.k == NK::Bin && (Op)n.op == Op::And && pool[n.b].k == NK::Const && std::popcount(pool[n.b].imm) <= 8) return 1 << std::popcount(pool[n.b].imm);
        return n.w == 1 && n.k != NK::Flags && !n.sgn && n.k != NK::Sp ? 256 : 0;
    }
    u64 option(int id, int i) const {
        const Node& n = pool[id];
        if (n.k != NK::Bin || (Op)n.op != Op::And || pool[n.b].k != NK::Const) return (u64)i;
        u64 m = pool[n.b].imm, v = 0;
        for (; m; m &= m - 1, i >>= 1) if (i & 1) v |= m & (0 - m);
        return v;
    }

    int number(u64 v, int w, bool addr = false) { Node n; n.k = NK::Const; n.w = (u8)w; n.imm = cut(v, w); n.addr = addr; return add(n); }
    int stack(i64 off) { Node n; n.k = NK::Sp; n.w = (u8)ptr; n.imm = (u64)off; n.sp = off > kFrame || off < -kFrame ? kAnywhere : off; return add(n); }
    int leaf(u64 what, int w, i64 sp = kFar) {
        const u64 key = (((u64)(uintptr_t)st * 0x9E3779B97F4A7C15ull) ^ what) * 0xD6E8FEB86659FD93ull ^ (u64)w;
        const auto [it, fresh] = leaves.try_emplace(key, 0);
        if (fresh) {
            Node n;
            n.w = (u8)w;
            n.imm = key;
            n.sgn = w == 1 && what == kFlags;
            n.sp = sp;
            it->second = add(n);
        } else if (!cur->facts.empty()) std::erase_if(cur->facts, [&](const Fact& x) { return holdsNode(x.node, it->second); });
        return it->second;
    }
    bool holdsNode(int n, int what) {
        if (n == what) return true;
        if (n < what) return false;
        const Node& x = pool[n];
        return (x.a >= 0 && holdsNode(x.a, what)) || (x.b >= 0 && holdsNode(x.b, what)) || (x.c >= 0 && holdsNode(x.c, what));
    }
    bool isC(int n) const { return pool[n].k == NK::Const; }

    int settle(int id) {
        if (pool[id].k == NK::Const) return id;
        for (const Fact& x : cur->facts) if (x.node == id && x.n == 1) return number(x.v[0], pool[id].w);
        return id;
    }

    int cast(int a, int w, bool sgn) {
        const Node x = pool[a];
        if (x.w == w) return a;
        if (x.k == NK::Const && !x.addr) return number(w > x.w && sgn ? (u64)signedOf(x.imm, x.w) : x.imm, w);
        if (w < x.w) {
            if (x.k == NK::Cast) {
                const int from = pool[x.a].w;
                return from == w ? x.a : from > w ? cast(x.a, w, false) : cast(x.a, w, x.sgn);
            }
            if (x.k == NK::Insert) {
                const int in = pool[x.b].w;
                if (!x.imm && in >= w) return cast(x.b, w, false);
                if ((int)x.imm >= w) return cast(x.a, w, false);
                return insert(cast(x.a, w, false), x.b, (int)x.imm, w);
            }
            if (x.k == NK::Bin) {
                const Op op = (Op)x.op;
                const bool small = op == Op::And && isC(x.b) && !(pool[x.b].imm & ~maskOf(w)) && std::popcount(pool[x.b].imm) <= 8;
                if (!small && (op == Op::Add || op == Op::Sub || op == Op::Mul || op == Op::And || op == Op::Or || op == Op::Xor)) return bin(op, cast(x.a, w, false), cast(x.b, w, false), w);
                if (op == Op::Shl && isC(x.b)) return pool[x.b].imm < (u64)w * 8 ? bin(op, cast(x.a, w, false), x.b, w) : number(0, w);
                if (op == Op::Shr && isC(x.b)) {
                    const u64 by = pool[x.b].imm;
                    const Node y = pool[x.a];
                    if (y.k == NK::Bin && (Op)y.op == Op::Or && by) return bin(Op::Or, cast(bin(Op::Shr, y.a, x.b, x.w), w, false), cast(bin(Op::Shr, y.b, x.b, x.w), w, false), w);
                }
            }
            if (x.k == NK::Un && (UOp)x.op != UOp::LNot) return un((UOp)x.op, cast(x.a, w, false), w);
        } else if (x.k == NK::Cast && x.w > pool[x.a].w && (!x.sgn || sgn)) return cast(x.a, w, x.sgn);
        Node n;
        n.k = NK::Cast;
        n.w = (u8)w;
        n.sgn = sgn && w > x.w;
        n.a = a;
        return settle(add(n));
    }

    int insert(int base, int v, int at, int w) {
        if (!at && (pool[v].w >= w || (isC(base) && !pool[base].addr && !(pool[base].imm & ~maskOf(pool[v].w))))) return cast(v, w, false);
        if (isC(base) && isC(v) && !pool[base].addr && !pool[v].addr) {
            const u64 m = maskOf(pool[v].w) << (at * 8);
            return number((pool[base].imm & ~m) | (pool[v].imm << (at * 8) & m), w);
        }
        Node n;
        n.k = NK::Insert;
        n.w = (u8)w;
        n.imm = (u64)at;
        n.a = base;
        n.b = v;
        return settle(add(n));
    }

    int un(UOp op, int a, int w) {
        if (isC(a) && !pool[a].addr) return number(op == UOp::Neg ? 0 - pool[a].imm : op == UOp::Not ? ~pool[a].imm : pool[a].imm == 0, w);
        Node n;
        n.k = NK::Un;
        n.w = (u8)w;
        n.op = (u8)op;
        n.a = a;
        return settle(add(n));
    }

    std::optional<u64> everywhere(int id, const std::vector<std::pair<int, u64>>& given = {}) {
        if (!pool[id].moves) return with(id, given);
        static constexpr u64 kWide[] = {0x140000000ull, 0x180000000ull, 0x10000ull, 0x7FFFFFF00000ull, 0x7FF6A1230000ull, 0x7FFB5C8E0000ull, 0x7FF712340000ull, 0x7FFDE9750000ull,
                                        0x555555554000ull, 0x7F3A91C6D000ull, 0x100000000ull, 0x1F4C8710000ull, 0x2A67B0F50000ull, 0x7FFA0D4B0000ull, 0x7FF85EE20000ull, 0x7FFC72390000ull};
        static constexpr u64 kSmall[] = {0x400000, 0x10000000, 0x10000, 0x7FF00000, 0x01230000, 0x5C8E0000, 0x72340000, 0x69750000, 0x56555000, 0x0F3A9000, 0x00C10000, 0x2A670000};
        std::optional<u64> all;
        const u64 was = place;
        for (const u64 to : f.x64 ? std::span<const u64>(kWide) : std::span<const u64>(kSmall)) {
            place = to;
            const auto r = with(id, given);
            if (!r || (all && *all != *r)) { all.reset(); break; }
            all = r;
        }
        place = was;
        return all;
    }

    int bin(Op op, int a, int b, int w) {
        const bool swaps = op == Op::Add || op == Op::Mul || op == Op::And || op == Op::Or || op == Op::Xor;
        if (swaps && (isC(a) && !isC(b))) std::swap(a, b);
        const Node x = pool[a], y = pool[b];
        if (x.k == NK::Const && y.k == NK::Const) {
            const bool moves = (op == Op::Add && x.addr != y.addr) || (op == Op::Sub && x.addr && !y.addr);
            if ((!x.addr && !y.addr) || moves || (x.addr && y.addr && op == Op::Sub))
                if (const auto r = work(op, x.imm, y.imm, w, x.w)) return number(*r, w, moves);
        }
        if (!isCompare(op)) {
            if (y.k == NK::Const) {
                const u64 c = y.imm;
                if (x.k == NK::Sp && w == ptr && !y.addr && (op == Op::Add || op == Op::Sub)) return stack((i64)x.imm + (op == Op::Add ? 1 : -1) * signedOf(c, w));
                if (!c && (op == Op::Add || op == Op::Sub || op == Op::Or || op == Op::Xor || op == Op::Shl || op == Op::Shr || op == Op::Sar || op == Op::Rol || op == Op::Ror)) return a;
                if (!c && (op == Op::And || op == Op::Mul)) return b;
                if (c == 1 && op == Op::Mul) return a;
                if (c == maskOf(w) && op == Op::And) return a;
                if (op == Op::Shr && c < (u64)w * 8 && x.k == NK::Bin && (Op)x.op == Op::Shl && isC(x.b) && pool[x.b].imm == c && pool[x.a].k == NK::Cast && pool[pool[x.a].a].w * 8 + (int)c <= w * 8 && !pool[x.a].sgn) return x.a;
                if (op == Op::Shr && x.k == NK::Cast && !x.sgn && c >= (u64)pool[x.a].w * 8 && c < (u64)w * 8) return number(0, w);
                if (op == Op::And && x.k == NK::Cast && x.w > pool[x.a].w && !(x.sgn && (c & ~maskOf(pool[x.a].w)))) {
                    const int from = pool[x.a].w;
                    return cast(bin(Op::And, x.a, number(c, from), from), w, false);
                }
                if ((op == Op::Add || op == Op::Xor || op == Op::And || op == Op::Or || op == Op::Mul) && x.k == NK::Bin && (Op)x.op == op && isC(x.b) && !y.addr && !pool[x.b].addr)
                    return bin(op, x.a, number(*work(op, pool[x.b].imm, c, w, w), w), w);
            }
            if (a == b) {
                if (op == Op::Sub || op == Op::Xor) return number(0, w);
                if (op == Op::And || op == Op::Or) return a;
            }
            if (op == Op::Sub && x.k == NK::Sp && y.k == NK::Sp) return number(x.imm - y.imm, w);
            if (swaps && a < b && !isC(b)) std::swap(a, b);
        } else if (a == b && x.k != NK::Const) return number(op == Op::Eq || op == Op::Sle || op == Op::Sge || op == Op::Ule || op == Op::Uge, w);
        Node n;
        n.k = NK::Bin;
        n.w = (u8)w;
        n.op = (u8)op;
        n.a = a;
        n.b = b;
        const int id = add(n);
        if (isCompare(op) && pool[id].moves && pool[id].root == kNone) if (const auto r = everywhere(id)) return number(*r, w);
        return settle(id);
    }

    int cond(CC cc, int flags) {
        const Node x = pool[flags];
        if (x.k == NK::Flags) {
            const int w = pool[x.a].w;
            if (isC(x.a) && !x.moves && (x.b < 0 || isC(x.b)) && (x.c < 0 || isC(x.c)))
                if (const auto r = holds(cc, (FK)x.op, pool[x.a].imm, x.b < 0 ? 0 : pool[x.b].imm, x.c < 0 ? 0 : pool[x.c].imm, w)) return number(*r, 1);
            if (x.a == x.b && (FK)x.op == FK::Cmp) if (const auto r = holds(cc, FK::Cmp, 0, 0, 0, w)) return number(*r, 1);
        }
        Node n;
        n.k = NK::Cond;
        n.w = 1;
        n.op = (u8)cc;
        n.a = flags;
        const int id = add(n);
        if (x.moves && x.root == kNone) if (const auto r = everywhere(id)) return number(*r, 1);
        return settle(id);
    }

    std::optional<u64> run(int id) {
        const Node& n = pool[id];
        if (n.k == NK::Const) return n.addr ? cut(n.imm - f.prog.image()->imageBase() + place, n.w) : n.imm;
        if (stamp[id] == now) return value[id];
        std::optional<u64> r;
        const auto at = [&](int x) { return x < 0 ? std::optional<u64>(0) : run(x); };
        switch (n.k) {
            case NK::Un: if (const auto a = at(n.a)) r = (UOp)n.op == UOp::Neg ? cut(0 - *a, n.w) : (UOp)n.op == UOp::Not ? cut(~*a, n.w) : *a == 0; break;
            case NK::Bin: { const auto a = at(n.a), b = at(n.b); if (a && b) r = work((Op)n.op, *a, *b, n.w, pool[n.a].w); break; }
            case NK::Cast: if (const auto a = at(n.a)) r = cut(n.sgn ? (u64)signedOf(*a, pool[n.a].w) : *a, n.w); break;
            case NK::Insert: {
                const auto a = at(n.a), b = at(n.b);
                const u64 m = maskOf(pool[n.b].w) << (n.imm * 8);
                if (a && b) r = cut((*a & ~m) | (*b << (n.imm * 8) & m), n.w);
                break;
            }
            case NK::Cond: {
                const Node& x = pool[n.a];
                if (x.k != NK::Flags) break;
                const auto a = at(x.a), b = at(x.b), c = at(x.c);
                if (a && b && c) if (const auto h = holds((CC)n.op, (FK)x.op, *a, *b, *c, pool[x.a].w)) r = *h;
                break;
            }
            case NK::Select: { const auto a = at(n.a); if (a) r = at(*a ? n.b : n.c); break; }
            case NK::Pick: { const auto a = at(n.a); if (a) { const auto& t = lists[n.imm]; const auto it = t.find((int)*a); if (it != t.end()) r = it->second; } break; }
            default: break;
        }
        if (r) { stamp[id] = now; value[id] = *r; }
        return r;
    }
    using Given = std::vector<std::pair<int, u64>>;
    std::optional<u64> with(int id, const Given& given) {
        ++now;
        for (const auto& [root, v] : given) { stamp[root] = now; value[root] = v; }
        return run(id);
    }

    int rebuild(int id, int root, int by, std::vector<int>& touched) {
        if (id == root) return by;
        if (id < root) return id;
        if (swapped[id] >= 0) return swapped[id];
        const Node n = pool[id];
        const int a = n.a < 0 ? -1 : rebuild(n.a, root, by, touched), b = n.b < 0 ? -1 : rebuild(n.b, root, by, touched), c = n.c < 0 ? -1 : rebuild(n.c, root, by, touched);
        int r = id;
        if (a != n.a || b != n.b || c != n.c) switch (n.k) {
            case NK::Un: r = un((UOp)n.op, a, n.w); break;
            case NK::Bin: r = bin((Op)n.op, a, b, n.w); break;
            case NK::Cast: r = cast(a, n.w, n.sgn); break;
            case NK::Insert: r = insert(a, b, (int)n.imm, n.w); break;
            case NK::Cond: r = cond((CC)n.op, a); break;
            case NK::Select: if (isC(a)) r = pool[a].imm ? b : c; else { Node x = n; x.a = a; x.b = b; x.c = c; r = settle(add(x)); } break;
            case NK::Pick: if (isC(a)) { const auto& t = lists[n.imm]; const auto it = t.find((int)pool[a].imm); if (it != t.end()) r = number(it->second, n.w); } break;
            case NK::Flags: { Node x = n; x.a = a; x.b = b; x.c = c; r = add(x); break; }
            default: break;
        }
        swapped[id] = r;
        touched.push_back(id);
        return r;
    }
    void learn(Known& s, int root, const std::vector<u64>& v) {
        Known* const was = std::exchange(cur, &s);
        std::erase_if(s.facts, [&](const Fact& x) { return x.node == root; });
        Fact fact;
        fact.node = root;
        fact.n = (int)v.size();
        std::copy(v.begin(), v.end(), fact.v);
        if (pool[root].k != NK::Leaf || v.size() > 1) s.facts.push_back(fact);
        if (v.size() == 1) {
            replace(s, root, number(v[0], pool[root].w));
        }
        cur = was;
    }
    void replace(Known& s, int root, int by) {
        Known* const was = std::exchange(cur, &s);
        std::vector<int> touched;
        for (int& x : s.r) if (x >= 0) x = rebuild(x, root, by, touched);
        for (auto& [key, x] : s.m) x = rebuild(x, root, by, touched);
        for (const int x : touched) swapped[x] = -1;
        cur = was;
    }
    void limit(Known& s, int node, const Range& span) {
        if (node < 0 || isC(node) || span == Range::whole(pool[node].w)) return;
        for (const Fact& x : s.facts) if (x.node == node && x.n) return;
        std::erase_if(s.facts, [&](const Fact& x) { return x.node == node; });
        if (s.facts.size() > 40) return;
        Fact x;
        x.node = node;
        x.span = span;
        s.facts.push_back(x);
    }
    void apply(Known& s, const std::vector<std::pair<int, std::vector<u64>>>& know, const Same& same) {
        for (const auto& [root, v] : know) learn(s, root, v);
        if (same.as >= 0) replace(s, same.node, same.as);
    }

    std::optional<Same> undo(int e, u64 c, bool& never) const {
        for (int hop = 0; hop < 64; ++hop) {
            const Node& n = pool[e];
            const Same here{e, -1, cut(c, n.w)};
            if (n.k == NK::Const) { never = !n.addr && n.imm != here.v; return std::nullopt; }
            if (n.k == NK::Un && (UOp)n.op != UOp::LNot) { c = cut((UOp)n.op == UOp::Neg ? 0 - c : ~c, n.w); e = n.a; continue; }
            if (n.k == NK::Cast && n.w > pool[n.a].w) {
                const int from = pool[n.a].w;
                const u64 low = cut(c, from);
                if (cut(n.sgn ? (u64)signedOf(low, from) : low, n.w) != here.v) { never = true; return std::nullopt; }
                c = low;
                e = n.a;
                continue;
            }
            if (n.k != NK::Bin || n.moves) return here;
            const Op op = (Op)n.op;
            const bool right = isC(n.b);
            if (!right && !(isC(n.a) && op == Op::Sub)) return here;
            const u64 k = pool[right ? n.b : n.a].imm;
            const unsigned bits = n.w * 8u;
            switch (op) {
                case Op::Add: c -= k; break;
                case Op::Sub: c = right ? c + k : k - c; break;
                case Op::Xor: c ^= k; break;
                case Op::Mul: if (!(k & 1)) return here; c *= inverse(k); break;
                case Op::Rol: c = *work(Op::Ror, c, k % bits, n.w, n.w); break;
                case Op::Ror: c = *work(Op::Rol, c, k % bits, n.w, n.w); break;
                default: return here;
            }
            c = cut(c, n.w);
            e = right ? n.a : n.b;
        }
        return std::nullopt;
    }

    std::optional<Same> solve(int c, bool want, bool& never) const {
        for (int hop = 0; hop < 16; ++hop) {
            const Node& n = pool[c];
            int a = -1, b = -1;
            bool eq = false;
            if (n.k == NK::Bin && ((Op)n.op == Op::Eq || (Op)n.op == Op::Ne)) { a = n.a; b = n.b; eq = ((Op)n.op == Op::Eq) == want; }
            else if (n.k == NK::Cond && ((CC)n.op == CC::Z || (CC)n.op == CC::NZ) && pool[n.a].k == NK::Flags) {
                const Node& x = pool[n.a];
                eq = ((CC)n.op == CC::Z) == want;
                a = x.a;
                if ((FK)x.op == FK::Cmp) b = x.b;
                else if ((FK)x.op != FK::Res && !((FK)x.op == FK::Test && x.a == x.b)) return std::nullopt;
            } else return std::nullopt;
            if (b >= 0 && isC(a)) std::swap(a, b);
            if (b >= 0 && !isC(b)) {
                if (!eq || pool[a].moves || pool[b].moves || pool[a].sp != kFar || pool[b].sp != kFar) return std::nullopt;
                return Same{std::max(a, b), std::min(a, b), 0};
            }
            if (b >= 0 && pool[b].addr) return std::nullopt;
            const u64 v = b < 0 ? 0 : pool[b].imm;
            int t = a;
            while (pool[t].k == NK::Cast && pool[t].w > pool[pool[t].a].w && !pool[t].sgn) t = pool[t].a;
            if ((pool[t].k == NK::Cond || (pool[t].k == NK::Bin && isCompare((Op)pool[t].op))) && v <= 1) { c = t; want = eq == (v == 1); continue; }
            return eq ? undo(a, v, never) : std::nullopt;
        }
        return std::nullopt;
    }

    void lend(i64 off) {
        if (off != kAnywhere) open.insert(off);
        if (off < lent) { lent = off; restart = true; }
    }
    void write(int at, int v, int w) {
        const Node a = pool[at];
        if (v >= 0 && pool[v].sp != kFar && a.k != NK::Sp) lend(pool[v].sp);
        if (a.k == NK::Sp && a.sp != kAnywhere) {
            const i64 off = (i64)a.imm;
            auto it = cur->find(kSlots + off - 15);
            while (it != cur->m.end() && it->first < kSlots + off + w) it = it->first + pool[it->second].w > kSlots + off ? cur->m.erase(it) : std::next(it);
            if (v >= 0 && pool[v].w == std::min(w, 8)) cur->set(kSlots + off, v);
            if (v >= 0 && pool[v].sp != kFar) kept.push_back({off, pool[v].sp});
            return;
        }
        if (a.sp != kFar) {
            spoil(a.sp == kAnywhere || !forward(at) ? kAnywhere : a.sp);
            return;
        }
        loose();
    }
    bool forward(int id) const {
        const Node& n = pool[id];
        if (n.k == NK::Sp) return true;
        if (n.k == NK::Const) return signedOf(n.imm, n.w) >= 0;
        if (n.k == NK::Bin && ((Op)n.op == Op::Add || (Op)n.op == Op::Mul || (Op)n.op == Op::Shl)) return forward(n.a) && forward(n.b);
        if (n.k == NK::Bin && (Op)n.op == Op::And) return forward(n.a) || forward(n.b);
        return n.k == NK::Cast && !n.sgn && n.w == 8 && pool[n.a].w <= 4;
    }
    void spoil(i64 from) {
        std::erase_if(cur->m, [&](const auto& x) { return x.first >= kSlots - (1ll << 38) && (from == kAnywhere || x.first - kSlots >= from) && !keys.count(x.first - kSlots); });
    }
    void loose() { if (lent != kFar) spoil(lent); }

    int read(int loc) {
        int n = cur->get(loc);
        if (n >= 0) return n;
        n = leaf(loc, loc == kFlags ? 1 : loc < 16 ? ptr : 8, loc == kRsp ? kAnywhere : kFar);
        cur->set(loc, n);
        return n;
    }

    int load(int at, const Expr& e) {
        const Node a = pool[at];
        const int w = std::min<int>(e.w, 8);
        if (a.k != NK::Sp || a.sp == kAnywhere) {
            const int n = leaf((u64)(uintptr_t)&e, w);
            pool[n].system |= a.system;
            return n;
        }
        const i64 off = (i64)a.imm;
        auto it = cur->find(kSlots + off - 15);
        for (; it != cur->m.end() && it->first < kSlots + off + w; ++it) {
            const Node x = pool[it->second];
            if (it->first + x.w <= kSlots + off) continue;
            const i64 skip = kSlots + off - it->first;
            if (skip < 0 || skip + w > x.w) return leaf((u64)(uintptr_t)&e, w);
            if (!skip) return cast(it->second, w, false);
            return cast(bin(Op::Shr, it->second, number((u64)skip * 8, 1), x.w), w, false);
        }
        const int n = leaf((u64)off ^ 0x5107ull << 48, w);
        pool[n].slot = off;
        cur->set(kSlots + off, n);
        return n;
    }

    int lanes(const Expr& e, const std::vector<int>& p) {
        const std::string& name = e.name;
        if (name == "__PAIR64__" && p.size() == 2 && pool[p[0]].w == 4 && pool[p[1]].w == 4) return bin(Op::Or, bin(Op::Shl, cast(p[0], 8, false), number(32, 1), 8), cast(p[1], 8, false), 8);
        if (!name.starts_with("_mm_") || p.empty() || e.w < 4) return -1;
        const auto is = [&](const char* n) { return name.compare(4, std::string::npos, n) == 0; };
        for (const int x : p) if (pool[x].size > 60) return -1;
        if (is("cvtsi32_si128") || is("cvtsi64_si128") || is("move_epi64")) return cast(p[0], 8, false);
        if (is("cvtsi128_si32")) return cast(p[0], 4, false);
        if (is("cvtsi128_si64")) return cast(p[0], 8, false);
        if (is("set1_epi32") && pool[p[0]].w == 4) return bin(Op::Or, bin(Op::Shl, cast(p[0], 8, false), number(32, 1), 8), cast(p[0], 8, false), 8);
        if (p.size() != 2 || pool[p[0]].w != 8) return -1;
        const bool shift = pool[p[1]].w < 8 || isC(p[1]);
        if (pool[p[1]].w == 8) {
            if (is("xor_si128")) return bin(Op::Xor, p[0], p[1], 8);
            if (is("or_si128")) return bin(Op::Or, p[0], p[1], 8);
            if (is("and_si128")) return bin(Op::And, p[0], p[1], 8);
            if (is("andnot_si128")) return bin(Op::And, un(UOp::Not, p[0], 8), p[1], 8);
            if (is("add_epi64")) return bin(Op::Add, p[0], p[1], 8);
            if (is("sub_epi64")) return bin(Op::Sub, p[0], p[1], 8);
            if (is("mul_epu32")) return bin(Op::Mul, cast(cast(p[0], 4, false), 8, false), cast(cast(p[1], 4, false), 8, false), 8);
        }
        static const struct { const char* name; Op op; int w; bool shift; } kOps[] = {
            {"add_epi8", Op::Add, 1, false}, {"add_epi16", Op::Add, 2, false}, {"add_epi32", Op::Add, 4, false}, {"sub_epi8", Op::Sub, 1, false}, {"sub_epi16", Op::Sub, 2, false}, {"sub_epi32", Op::Sub, 4, false},
            {"mullo_epi16", Op::Mul, 2, false}, {"mullo_epi32", Op::Mul, 4, false}, {"slli_epi16", Op::Shl, 2, true}, {"slli_epi32", Op::Shl, 4, true}, {"slli_epi64", Op::Shl, 8, true},
            {"srli_epi16", Op::Shr, 2, true}, {"srli_epi32", Op::Shr, 4, true}, {"srli_epi64", Op::Shr, 8, true}, {"srai_epi16", Op::Sar, 2, true}, {"srai_epi32", Op::Sar, 4, true}};
        for (const auto& k : kOps) {
            if (!is(k.name)) continue;
            if (k.shift && (!shift || !isC(p[1]) || pool[p[1]].imm >= (u64)k.w * 8)) return -1;
            if (!k.shift && pool[p[1]].w != 8) return -1;
            int all = -1;
            for (int at = 0; at < 8; at += k.w) {
                const auto lane = [&](int x) { return cast(at ? bin(Op::Shr, x, number((u64)at * 8, 1), 8) : x, k.w, false); };
                const int one = cast(bin(k.op, lane(p[0]), k.shift ? number(pool[p[1]].imm, 1) : lane(p[1]), k.w), 8, false);
                const int put = at ? bin(Op::Shl, one, number((u64)at * 8, 1), 8) : one;
                all = all < 0 ? put : bin(Op::Or, all, put, 8);
            }
            return all;
        }
        return -1;
    }

    int eval(const ExprPtr& e, ExprPtr* out) {
        ExprPtr fresh;
        const auto part = [&](size_t i) {
            ExprPtr r;
            const int n = eval(e->a[i], out ? &r : nullptr);
            if (out && r != e->a[i]) {
                if (!fresh) fresh = std::make_shared<Expr>(*e);
                fresh->a[i] = r;
            }
            return n;
        };
        int n = -1;
        switch (e->k) {
            case EK::Const: n = e->fp ? leaf((u64)(uintptr_t)e.get(), std::min<int>(e->w, 8)) : number(e->imm, std::min<int>(e->w, 8), e->isAddr); break;
            case EK::StackAddr: n = stack((i64)e->imm); break;
            case EK::Var:
                if (e->fp || (e->w > 8 && e->var != kFlags && (e->var < kXmm0 || e->var >= kSt0))) n = leaf((u64)(uintptr_t)e.get(), std::min<int>(e->w, 8));
                else if (e->var >= kXmm0 && e->var < kSt0) n = cast(read(e->var), std::min<int>(e->w, 8), false);
                else if (e->var >= kSt0 && e->var < kFlags) n = leaf((u64)(uintptr_t)e.get(), std::min<int>(e->w, 8));
                else if (e->var < 16 || e->var == kFlags) { n = read(e->var); if (e->var < 16) n = cast(n, e->w, false); }
                else {
                    n = cur->get(e->var);
                    if (n < 0) cur->set(e->var, n = leaf((u64)e->var, e->w));
                    n = cast(n, e->w, false);
                }
                break;
            case EK::Load: {
                const int at = part(0);
                n = e->fp ? leaf((u64)(uintptr_t)e.get(), e->w) : load(at, *e);
                if (out && pool[at].k == NK::Sp && isC(n)) {
                    folded.insert(pool[at].sp);
                    if (const auto w = wrote.find(pool[at].sp); w != wrote.end() && w->second.second + 8 > turn) echoed.insert(w->second.first);
                }
                break;
            }
            case EK::Un: { const int a = part(0); n = e->fp ? -1 : un(e->uop, a, e->w); break; }
            case EK::Bin: {
                const int a = part(0), b = part(1);
                if (e->fp || e->a[0]->fp || e->w > 8 || e->a[0]->w > 8 || pool[a].size + pool[b].size > 300) break;
                n = bin(e->op, a, b, e->w);
                break;
            }
            case EK::Cast: { const int a = part(0); if (!e->fp && !e->a[0]->fp) n = cast(a, std::min<int>(e->w, 8), e->sgn && e->a[0]->w <= 8); break; }
            case EK::Insert: { const int a = part(0), b = part(1); if (!e->fp && !e->a[1]->fp && e->w <= 8 && pool[a].size + pool[b].size < 300) n = insert(a, b, (int)e->imm, e->w); break; }
            case EK::Select: {
                const int a = part(0), b = part(1), c = part(2);
                if (e->fp || e->w > 8 || e->a[1]->fp) break;
                if (isC(a)) { n = pool[a].imm ? b : c; break; }
                if (pool[a].size + pool[b].size + pool[c].size > 300) break;
                Node x;
                x.k = NK::Select;
                x.w = e->w;
                x.a = a; x.b = b; x.c = c;
                n = settle(add(x));
                break;
            }
            case EK::Flags: {
                Node x;
                x.k = NK::Flags;
                x.w = 1;
                x.op = (u8)e->fk;
                x.imm = e->imm;
                bool ok = true;
                int size = 0;
                for (size_t i = 0; i < e->a.size(); ++i) {
                    const int p = part(i);
                    (i == 0 ? x.a : i == 1 ? x.b : x.c) = p;
                    ok &= !e->a[i]->fp && e->a[i]->w <= 8 && i < 3;
                    size += pool[p].size;
                }
                if (ok && e->fk == FK::Test && x.b >= 0 && x.a != x.b && pool[x.a].w == pool[x.b].w && size < 300) x.a = x.b = bin(Op::And, x.a, x.b, pool[x.a].w);
                if (ok && size < 300 && e->fk != FK::Fp && e->fk != FK::Ah) n = add(x);
                break;
            }
            case EK::Cond: n = cond(e->cc, part(0)); break;
            case EK::Call: case EK::Intrin: {
                if (e->tgt) {
                    ExprPtr r;
                    eval(e->tgt, out ? &r : nullptr);
                    if (out && r != e->tgt) { if (!fresh) fresh = std::make_shared<Expr>(*e); fresh->tgt = r; }
                }
                bool touches = e->k == EK::Intrin && e->name.starts_with("_Interlocked");
                std::vector<int> parts;
                for (size_t i = 0; i < e->a.size(); ++i) {
                    parts.push_back(part(i));
                    const i64 sp = pool[parts.back()].sp;
                    if (sp == kFar) continue;
                    lend(sp);
                    touches = true;
                }
                if (touches) loose();
                if (e->k == EK::Intrin && !e->fp) n = lanes(*e, parts);
                break;
            }
            default: break;
        }
        if (n < 0) {
            n = leaf((u64)(uintptr_t)e.get(), std::min<int>(e->w, 8));
            if (e->k == EK::Intrin && (e->name.starts_with("__readgs") || e->name.starts_with("__readfs") || e->name.starts_with("NtCurrentTeb()"))) pool[n].system = true;
        }
        if (out) {
            *out = fresh ? simplify(fresh) : e;
            const Node& x = pool[n];
            if (x.k == NK::Const && e->k != EK::Const && !e->fp && e->w <= 8 && !e->tied && !(x.addr && e->k == EK::Var)) *out = mkConst(x.imm, e->w, x.addr);
        }
        return n;
    }

    void call(Stmt& s) {
        const Expr& c = *s.e;
        if (c.k == EK::Intrin) {
            if (c.once != 1 && !c.name.starts_with("__set") && c.name != "__readeflags" && c.name != "__writeeflags" && c.name != "__rdtsc") loose();
        } else {
            const int sp = cur->get(kRsp);
            const i64 top = sp >= 0 && pool[sp].k == NK::Sp ? pool[sp].sp : kAnywhere;
            const analysis::Function* to = f.callee(c);
            u32 given = 0;
            if (to) for (const Place& p : f.placesOf(*to, false)) { if (p.loc >= 0 && p.loc < 16) given |= 1u << p.loc; if (p.alt >= 0 && p.alt < 16) given |= 1u << p.alt; }
            else for (int k = 0; k < f.abi.ints; ++k) given |= 1u << f.abi.intReg[k];
            for (int k = 0; k < 16; ++k) if (given >> k & 1) if (const int n = cur->get(k); n >= 0 && pool[n].sp != kFar) lend(pool[n].sp);
            if (top == kAnywhere) spoil(kAnywhere);
            else {
                const i64 home = f.x64 && !f.abi.sysv ? 0x20 : 0;
                i64 end = top + home;
                const int most = to ? to->stackArgs : 12;
                for (int k = 0; k < most; ++k, end += ptr) {
                    const int n = cur->get(kSlots + end);
                    if (n < 0) { if (!to) break; continue; }
                    if (pool[n].sp != kFar) lend(pool[n].sp);
                }
                cur->drop(kSlots - (1ll << 38), kSlots + end);
            }
            loose();
            if (!f.x64) {
                if (!to || s.w) cur->set(kRsp, -1);
                else if (to->retPop && top != kAnywhere) cur->set(kRsp, stack(top + to->retPop));
            }
        }
        for (const int r : s.clob) cur->set(r, -1);
        if (s.def >= 0) cur->set(s.def, -1);
    }

    void step(Stmt& s, bool change, int& probe, int& since) {
        st = &s;
        ++since;
        ++turn;
        if (s.k == SK::Assign) {
            ExprPtr r;
            int n = -1;
            const bool grows = s.def == kRsp;
            if (grows && s.e->k == EK::Bin && (s.e->op == Op::And || s.e->op == Op::Sub)) {
                const int sp = cur->get(kRsp);
                if (sp >= 0 && pool[sp].k == NK::Sp) {
                    if (s.e->op == Op::And && s.e->a[1]->k == EK::Const) n = stack((i64)pool[sp].imm + signedOf(s.e->a[1]->imm, s.e->w));
                    else if (s.e->a[1]->k == EK::Var && s.e->a[1]->var == kRax && since <= 3 && probe >= 0) n = stack((i64)pool[sp].imm - (i64)pool[probe].imm);
                }
            }
            if (n < 0) n = eval(s.e, change && !grows ? &r : nullptr);
            if (change && r && r != s.e) s.e = r;
            if (change && s.def >= 0 && s.def < 16 && s.def != kRsp && s.e->k == EK::Load && s.e->w == ptr && pool[n].k == NK::Sp && pool[n].sp != kAnywhere) s.e = mkStack(pool[n].sp, ptr);
            if (s.def < 0) return;
            if (s.def < 16) n = cast(n, ptr, false);
            if (s.def >= kSt0 && s.def < kFlags) return;
            if (s.def >= kXmm0 && s.def < kSt0) { cur->set(s.def, s.e->fp ? -1 : cast(n, 8, false)); return; }
            if (s.def == kFlags && pool[n].k != NK::Flags) n = -1;
            cur->set(s.def, n);
            return;
        }
        if (s.k == SK::Store) {
            ExprPtr a, r;
            const int v = eval(s.e, change ? &r : nullptr), at = eval(s.addr, change ? &a : nullptr);
            if (change) {
                s.e = r;
                s.addr = a;
                if (pool[at].k == NK::Sp) { if (isC(v) && !pool[v].addr) wrote[pool[at].sp] = {&s, turn}; else wrote.erase(pool[at].sp); }
            }
            write(at, s.e->fp ? -1 : v, s.w ? s.w : s.e->w);
            return;
        }
        if (s.k == SK::Call) {
            ExprPtr r;
            const int rax = cur->get(kRax);
            eval(s.e, change ? &r : nullptr);
            if (change && r != s.e) s.e = r;
            if (const int at = change && s.e->k == EK::Call && !s.e->target && s.e->tgt ? eval(s.e->tgt, nullptr) : -1; at >= 0 && isC(at) && f.prog.function(pool[at].imm)) {
                auto to = std::make_shared<Expr>(*s.e);
                to->target = pool[at].imm;
                to->tgt.reset();
                s.e = to;
                f.prepareCall(s);
                if (f.prog.neverReturns(to->target)) { s.noret = true; s.def = -1; }
            }
            if (s.addr) eval(s.addr, nullptr);
            call(s);
            if (s.e->k == EK::Call) { probe = rax >= 0 && isC(rax) ? rax : -1; since = 0; }
            return;
        }
        if (s.k == SK::Asm) {
            if (s.e) eval(s.e, nullptr);
            const bool system = s.e && (s.e->name.find("syscall") != std::string::npos || s.e->name.find("sysenter") != std::string::npos || s.text.starts_with("syscall") || s.text.starts_with("int "));
            if (system) {
                for (const int r : {kRbx, kRcx, kRdx, kRsi, kRdi, kR8, kR9, kR10}) if (const int n = cur->get(r); n >= 0 && pool[n].sp != kFar) lend(pool[n].sp);
                if (const int sp = cur->get(kRsp); framed(sp)) for (int k = 5; k < 12; ++k) if (const int n = cur->get(kSlots + pool[sp].sp + k * ptr); n >= 0 && pool[n].sp != kFar) lend(pool[n].sp);
            }
            loose();
            if (system && !f.prog.image()->isUnix()) for (const int r : {kRcx, kRdx, kR8, kR9, kR10, kR11}) cur->set(r, -1);
            for (const int c : s.clob) cur->set(c, -1);
            return;
        }
        ExprPtr r;
        eval(s.e, change ? &r : nullptr);
        if (change && s.k != SK::Ret) s.e = r;
        for (const int c : s.clob) cur->set(c, -1);
        if (s.def >= 0) cur->set(s.def, -1);
    }

    void lose(i64 key, int n, int to) {
        if (pool[n].sp == kFar) return;
        if (key < 16 && !(live[to] >> key & 1)) return;
        lend(pool[n].sp);
    }
    static bool alike(const Known& a, const Known& b) { return std::equal(a.r, a.r + 17, b.r) && a.m == b.m && a.facts == b.facts; }
    bool meet(int to, Known& s, int edge) {
        const int from = edge / 2;
        std::erase_if(s.m, [&](const auto& x) { return x.first < kSlots - (1ll << 38) && x.first >= kFirstFree && !wide[x.first - kFirstFree]; });
        if (f.B[to].pred.size() < 2) {
            if (seen[to] && alike(in[to], s)) return false;
            seen[to] = 1;
            in[to] = s;
            return true;
        }
        auto& all = edges[to];
        auto it = std::find_if(all.begin(), all.end(), [&](const auto& x) { return x.first == edge; });
        if (it == all.end()) all.push_back({edge, s});
        else if (alike(it->second, s)) return false;
        else it->second = s;
        if (!seen[to]) { seen[to] = 1; in[to] = s; return true; }
        const bool tired = ++folds[to] > 60;
        Known d;
        for (bool again = true; again;) {
            again = false;
            arrived.clear();
            bool first = true;
            if (tired) { d = in[to]; first = false; }
            for (auto& [q, x] : all) {
                if (severed.count({q / 2, to})) continue;
                if (first) { d = x; first = false; arrived.push_back(q); continue; }
                const bool had = framed(d.r[kRbp]), has = framed(x.r[kRbp]);
                if (strict && had != has && (live[to] >> kRbp & 1)) {
                    std::vector<int> bad;
                    if (had) bad.push_back(q / 2);
                    else for (const int p : arrived) bad.push_back(p / 2);
                    std::erase_if(bad, [&](int p) { return based[p] != 0; });
                    if (!bad.empty() && trace(bad)) {
                        for (const int p : bad) severed.insert({p, to});
                        again = true;
                        break;
                    }
                }
                if (steady != kFar && !f.B[to].apart && !f.B[q / 2].apart && framed(d.r[kRsp]) && framed(x.r[kRsp]) && pool[d.r[kRsp]].sp != pool[x.r[kRsp]].sp && ((pool[d.r[kRsp]].sp == steady) != (pool[x.r[kRsp]].sp == steady))) {
                    if (pool[d.r[kRsp]].sp == steady) severed.insert({q / 2, to});
                    else for (const int p : arrived) severed.insert({p / 2, to});
                    again = true;
                    break;
                }
                Known y = x;
                blend(to, d, y, q);
                arrived.push_back(q);
            }
            if (first) return false;
        }
        if (alike(d, in[to])) return false;
        in[to] = std::move(d);
        return true;
    }
    void blend(int to, Known& d, Known& s, int from) {
        fresh.clear();
        if (!framed(d.r[kRsp]) && framed(s.r[kRsp])) d.r[kRsp] = s.r[kRsp];
        for (int k = 0; k < 17; ++k) {
            if (d.r[k] < 0 || d.r[k] == s.r[k]) { if (d.r[k] < 0 && s.r[k] >= 0 && k < 16) lose(k, s.r[k], to); continue; }
            if (k == kRsp && framed(d.r[k])) continue;
            if (const int n = k < 16 && (live[to] >> k & 1) ? merge(to, k, d, s, d.r[k], s.r[k], from) : -1; n >= 0) { d.r[k] = n; continue; }
            lose(k, d.r[k], to);
            if (s.r[k] >= 0) lose(k, s.r[k], to);
            d.r[k] = -1;
        }
        size_t out = 0, j = 0;
        for (size_t i = 0; i < d.m.size(); ++i) {
            while (j < s.m.size() && s.m[j].first < d.m[i].first) lose(s.m[j].first, s.m[j].second, to), ++j;
            const bool both = j < s.m.size() && s.m[j].first == d.m[i].first;
            if (both && s.m[j].second == d.m[i].second) { d.m[out++] = d.m[i]; ++j; continue; }
            if (both) if (const int n = merge(to, d.m[i].first, d, s, d.m[i].second, s.m[j].second, from); n >= 0) { d.m[out++] = {d.m[i].first, n}; ++j; continue; }
            lose(d.m[i].first, d.m[i].second, to);
        }
        d.m.resize(out);
        std::vector<Fact> facts;
        for (const Fact& x : d.facts) {
            if (std::find(fresh.begin(), fresh.end(), x.node) != fresh.end()) { facts.push_back(x); continue; }
            const auto it = std::find_if(s.facts.begin(), s.facts.end(), [&](const Fact& y) { return y.node == x.node; });
            Fact all = x;
            bool ok = it != s.facts.end();
            if (ok && (!x.n || !it->n)) {
                const int w = pool[x.node].w;
                all.span = x.reach(w);
                all.span.hull(it->reach(w));
                all.n = 0;
                if (all.span != Range::whole(w)) facts.push_back(all);
                continue;
            }
            for (int i = 0; ok && i < it->n; ++i) {
                if (std::find(all.v, all.v + all.n, it->v[i]) != all.v + all.n) continue;
                if ((ok = all.n < (int)kFew)) all.v[all.n++] = it->v[i];
            }
            if (ok) { std::sort(all.v, all.v + all.n); facts.push_back(all); }
        }
        std::sort(facts.begin(), facts.end(), [](const Fact& a, const Fact& b) { return a.node < b.node; });
        d.facts = std::move(facts);
    }
    std::vector<int> fresh, arrived, folds;
    std::vector<std::vector<std::pair<int, Known>>> edges;
    std::vector<char> loops;
    std::map<std::pair<int, i64>, int> joins;
    void allow(Known& s, int node, const std::vector<u64>& v) {
        auto it = std::find_if(s.facts.begin(), s.facts.end(), [&](const Fact& x) { return x.node == node; });
        if (it == s.facts.end()) { s.facts.push_back({}); it = s.facts.end() - 1; it->node = node; }
        it->n = (int)v.size();
        std::copy(v.begin(), v.end(), it->v);
        std::sort(it->v, it->v + it->n);
        if (std::find(fresh.begin(), fresh.end(), node) == fresh.end()) fresh.push_back(node);
    }
    int special(int to, i64 key, int w) {
        const u64 id = ((u64)to * 0x9E3779B97F4A7C15ull ^ (u64)key) * 0xD6E8FEB86659FD93ull ^ (u64)w << 56 ^ 0x4A01;
        const auto [it, fresh] = leaves.try_emplace(id, 0);
        if (fresh) {
            Node n;
            n.w = (u8)w;
            n.op = 1;
            n.imm = id;
            it->second = add(n);
        }
        return it->second;
    }
    int merge(int to, i64 key, Known& d, Known& s, int a, int b, int from) {
        if (a < 0 || b < 0 || pool[a].w != pool[b].w || pool[a].w > 8 || pool[a].k == NK::Flags || pool[b].k == NK::Flags) return -1;
        const int w = pool[a].w;
        int& turns = joins[{to, key}];
        if (turns > 300) return -1;
        ++turns;
        const int gate = special(to, -1, 1);
        if (!loops[to]) {
            const auto fixed = [&](int n) { return isC(n) && !pool[n].moves; };
            const bool own = pool[a].k == NK::Pick && pool[a].a == gate;
            if (fixed(b) && (fixed(a) || own)) {
                std::map<int, u64> by;
                if (fixed(a)) for (const int q : arrived) by.try_emplace(q, pool[a].imm);
                else by = lists[pool[a].imm];
                by[from] = pool[b].imm;
                std::vector<u64> gates;
                for (const int q : arrived) gates.push_back((u64)q);
                if (std::find(gates.begin(), gates.end(), (u64)from) == gates.end()) gates.push_back((u64)from);
                if (gates.size() <= kFew) {
                    Node n;
                    n.k = NK::Pick;
                    n.w = (u8)w;
                    n.a = gate;
                    const auto [it, isNew] = listIds.try_emplace(by, (int)lists.size());
                    if (isNew) lists.push_back(by);
                    n.imm = (u64)it->second;
                    const int r = add(n);
                    allow(d, gate, gates);
                    return r;
                }
            }
        }
        const int own = special(to, key, w);
        std::vector<u64> all = a == own ? values(own, d) : values(a, d);
        if (all.empty()) return -1;
        if (b != own) {
            const auto more = values(b, s);
            if (more.empty()) return -1;
            for (const u64 v : more) if (std::find(all.begin(), all.end(), v) == all.end()) all.push_back(v);
        }
        if (all.size() > kFew) return -1;
        allow(d, own, all);
        return own;
    }

    bool mixes(const Node& n) const {
        if (n.k != NK::Bin) return false;
        const Op op = (Op)n.op;
        return op == Op::Rol || op == Op::Ror || ((op == Op::Shl || op == Op::Shr) && isC(n.a) && noisy(pool[n.a].imm, n.w)) || ((op == Op::Mul || op == Op::Xor) && isC(n.b) && std::popcount(pool[n.b].imm) > 4);
    }
    void slotsIn(int id, std::vector<i64>& all, int& left, bool under = false) const {
        const Node& n = pool[id];
        if (--left < 0) return;
        if (n.k == NK::Leaf && n.slot != kFar && under) all.push_back(n.slot);
        under |= mixes(n);
        for (const int x : {n.a, n.b, n.c}) if (x >= 0) slotsIn(x, all, left, under);
    }
    void findKeys(int c) {
        const Node& n = pool[c];
        if (n.root == kNone || n.k != NK::Cond || pool[n.a].k != NK::Flags) return;
        const Node& x = pool[n.a];
        if ((FK)x.op != FK::Cmp) return;
        const bool a = pool[x.a].mixed, b = pool[x.b].mixed, equal = (CC)n.op == CC::Z || (CC)n.op == CC::NZ;
        if (equal ? !a || !b : !a && !b) return;
        std::vector<i64> all;
        int left = 200;
        slotsIn(c, all, left);
        for (const i64 at : all) if (!open.count(at) && keys.insert(at).second) restart = true;
    }

    static bool noisy(u64 v, int w) {
        const int n = std::popcount(v), turns = std::popcount((v ^ v >> 1) & maskOf(w) >> 1);
        return w == 8 ? n >= 16 && n <= 48 && turns >= 20 && v >> 48 && v >> 48 != 0xFFFF : w == 4 && n >= 8 && n <= 24 && turns >= 9 && v >> 16 && v >> 16 != 0xFFFF;
    }
    static bool texty(u64 v) {
        for (int i = 0; i < 8; ++i, v >>= 8) if ((v & 0xFF) && ((v & 0xFF) < 0x20 || (v & 0xFF) > 0x7E)) return false;
        return true;
    }
    bool scrambled(int c) const {
        const Node& n = pool[c];
        if (n.mixed) return true;
        if (n.k != NK::Cond || pool[n.a].k != NK::Flags) return false;
        const Node& x = pool[n.a];
        return (FK)x.op == FK::Cmp && ((isC(x.a) && noisy(pool[x.a].imm, pool[x.a].w)) || (isC(x.b) && noisy(pool[x.b].imm, pool[x.b].w)));
    }

    using Options = std::vector<std::pair<int, std::vector<u64>>>;
    bool gather(int id, const Known& s, Options& all, int& left) const {
        const Node& n = pool[id];
        if (--left < 0) return false;
        if (n.k == NK::Const) return true;
        for (const auto& x : all) if (x.first == id) return true;
        for (const Fact& x : s.facts) if (x.node == id && x.n) { all.push_back({id, {x.v, x.v + x.n}}); return true; }
        const auto free = [&](int count) {
            std::vector<u64> v;
            for (int i = 0; i < count; ++i) v.push_back(option(id, i));
            all.push_back({id, std::move(v)});
            return true;
        };
        const bool yes = n.k == NK::Cond || (n.k == NK::Bin && isCompare((Op)n.op));
        if (n.root == id && !yes) { const int count = choices(id); return count && free(count); }
        if (n.k == NK::Leaf || n.k == NK::Sp) return false;
        const size_t before = all.size();
        bool ok = true;
        for (const int x : {n.a, n.b, n.c}) if (ok && x >= 0) ok = gather(x, s, all, left);
        if (ok || !yes) return ok;
        all.resize(before);
        all.push_back({id, {0, 1}});
        return true;
    }
    template <class F> bool each(int id, const Options& all, F&& f) {
        size_t count = 1;
        for (const auto& x : all) if ((count *= x.second.size()) > (pool[id].moves ? 64 : 1024)) return false;
        std::vector<size_t> at(all.size(), 0);
        std::vector<std::pair<int, u64>> given(all.size());
        for (size_t i = 0; i < count; ++i) {
            for (size_t k = 0; k < all.size(); ++k) given[k] = {all[k].first, all[k].second[at[k]]};
            const auto r = everywhere(id, given);
            if (!r || !f(*r, given)) return false;
            for (size_t k = 0; k < all.size() && ++at[k] == all[k].second.size(); ++k) at[k] = 0;
        }
        return true;
    }
    std::vector<u64> values(int id, const Known& s) {
        std::vector<u64> r;
        if (id < 0 || pool[id].k == NK::Flags || pool[id].k == NK::Sp || (isC(id) && pool[id].moves)) return r;
        if (isC(id)) return {pool[id].imm};
        Options all;
        int left = 120;
        if (!gather(id, s, all, left)) return r;
        if (!each(id, all, [&](u64 v, const auto&) { if (std::find(r.begin(), r.end(), v) == r.end()) r.push_back(v); return r.size() <= kFew; })) r.clear();
        return r;
    }

    struct Way { bool open[2] = {true, true}; bool cond = false, hint = false; int dead = -1; int node = -1, side = 0; u64 v = 0; Options know[2]; Same same[2]; int ranged = -1; Range span[2]; };
    Range spanOf(int id) const {
        const Node& n = pool[id];
        Range r = Range::whole(n.w);
        for (const Fact& x : cur->facts) if (x.node == id) r = x.reach(n.w);
        if (n.k == NK::Cast && !n.sgn && n.w > pool[n.a].w) r.to = std::min(r.to, maskOf(pool[n.a].w));
        if (n.k == NK::Bin && (Op)n.op == Op::And && isC(n.b) && !pool[n.b].addr) r.to = std::min(r.to, pool[n.b].imm);
        r.agree(n.w);
        return r;
    }
    static void bound(Range& r, CC cc, u64 c, int w) {
        const i64 s = signedOf(c, w);
        switch (cc) {
            case CC::B:   if (!c) r.from = r.to + 1, r.to = 0, r.from = 1; else r.to = std::min(r.to, c - 1); break;
            case CC::NB:  r.from = std::max(r.from, c); break;
            case CC::BE:  r.to = std::min(r.to, c); break;
            case CC::NBE: if (c == maskOf(w)) r.from = 1, r.to = 0; else r.from = std::max(r.from, c + 1); break;
            case CC::L:   if (s == INT64_MIN) r.low = 1, r.high = 0; else r.high = std::min(r.high, s - 1); break;
            case CC::NL:  r.low = std::max(r.low, s); break;
            case CC::LE:  r.high = std::min(r.high, s); break;
            case CC::NLE: if (s == INT64_MAX) r.low = 1, r.high = 0; else r.low = std::max(r.low, s + 1); break;
            case CC::Z:   r.from = std::max(r.from, c); r.to = std::min(r.to, c); r.low = std::max(r.low, s); r.high = std::min(r.high, s); break;
            case CC::NZ:
                if (r.from == c && r.to == c) { r.from = 1; r.to = 0; return; }
                if (r.from == c) ++r.from;
                if (r.to == c) --r.to;
                if (r.low == s && r.low < r.high) ++r.low;
                if (r.high == s && r.low < r.high) --r.high;
                break;
            default: return;
        }
        if (!r.empty()) r.agree(w);
    }
    void ranges(int c, Way& w) {
        const Node& n = pool[c];
        if (n.k != NK::Cond || pool[n.a].k != NK::Flags) return;
        const Node& x = pool[n.a];
        CC cc = (CC)n.op;
        int a = x.a;
        u64 v = 0;
        if ((FK)x.op == FK::Cmp) {
            int b = x.b;
            if (isC(a)) {
                std::swap(a, b);
                switch (cc) {
                    case CC::B: cc = CC::NBE; break;  case CC::NBE: cc = CC::B; break;
                    case CC::BE: cc = CC::NB; break;  case CC::NB: cc = CC::BE; break;
                    case CC::L: cc = CC::NLE; break;  case CC::NLE: cc = CC::L; break;
                    case CC::LE: cc = CC::NL; break;  case CC::NL: cc = CC::LE; break;
                    case CC::Z: case CC::NZ: break;
                    default: return;
                }
            }
            if (!isC(b) || pool[b].addr || isC(a)) return;
            v = pool[b].imm;
            if (cc == CC::S || cc == CC::NS) { if (v) return; cc = cc == CC::S ? CC::L : CC::NL; }
        } else if ((FK)x.op == FK::Test && x.a == x.b) {
            if (cc == CC::S) cc = CC::L;
            if (cc == CC::NS) cc = CC::NL;
        } else if ((FK)x.op == FK::Res) {
            if (cc == CC::S) cc = CC::L; else if (cc == CC::NS) cc = CC::NL; else if (cc != CC::Z && cc != CC::NZ) return;
        } else return;
        if (cc == CC::O || cc == CC::NO || cc == CC::P || cc == CC::NP || pool[a].moves || pool[a].sp != kFar) return;
        while (pool[a].k == NK::Cast && !pool[a].sgn && pool[a].w > pool[pool[a].a].w && v <= maskOf(pool[pool[a].a].w)) {
            a = pool[a].a;
            cc = cc == CC::L ? CC::B : cc == CC::NL ? CC::NB : cc == CC::LE ? CC::BE : cc == CC::NLE ? CC::NBE : cc;
        }
        const int size = pool[a].w;
        const Range was = spanOf(a);
        static constexpr CC kOther[] = {CC::NO, CC::O, CC::NB, CC::B, CC::NZ, CC::Z, CC::NBE, CC::BE, CC::NS, CC::S, CC::NP, CC::P, CC::NL, CC::L, CC::NLE, CC::LE};
        for (int i = 0; i < 2; ++i) {
            Range r = was;
            bound(r, i ? kOther[(int)cc] : cc, cut(v, size), size);
            if (r.empty()) { w.open[i] = false; continue; }
            if (!w.know[i].empty() || w.same[i].as >= 0) continue;
            if (r.from == r.to || r.low == r.high) {
                bool never = false;
                const u64 only = r.from == r.to ? r.from : cut((u64)r.low, size);
                if (const auto s = undo(a, only, never)) w.know[i].push_back({s->node, {s->v}});
                if (never) { w.open[i] = false; }
                continue;
            }
            w.ranged = a;
            w.span[i] = r;
        }
        if (!w.open[0] && !w.open[1]) w.open[0] = w.open[1] = true;
    }
    Way ways(int c) {
        Way w = weigh(c);
        if (w.open[0] && w.open[1]) ranges(c, w);
        return w;
    }
    Way weigh(int c) {
        Way w;
        w.cond = true;
        const Node n = pool[c];
        if (n.k == NK::Const) { w.open[n.imm != 0] = false; return w; }
        Options all;
        int left = 200;
        if (n.root != kNone && gather(c, *cur, all, left) && !(all.size() == 1 && all[0].first == c)) {
            Options some[2];
            for (auto& x : some) for (const auto& o : all) x.push_back({o.first, {}});
            const bool done = each(c, all, [&](u64 v, const auto& given) {
                auto& to = some[v == 0];
                for (size_t k = 0; k < given.size(); ++k) if (std::find(to[k].second.begin(), to[k].second.end(), given[k].second) == to[k].second.end()) to[k].second.push_back(given[k].second);
                return true;
            });
            if (done) {
               
                w.hint = heavy(n.mix);
                for (int i = 0; i < 2; ++i) {
                    if (!all.empty() && some[i][0].second.empty()) w.open[i] = false;
                    if (all.size() == 1 && some[i][0].second.size() == 1 && all[0].second.size() > 1) { w.node = all[0].first; w.side = i; w.v = some[i][0].second[0]; }
                    for (size_t k = 0; k < all.size(); ++k) if (some[i][k].second.size() < all[k].second.size() && some[i][k].second.size() <= kFew) w.know[i].push_back(some[i][k]);
                }
                return w;
            }
        }
        if (n.root == kNone) return w;
        for (int i = 0; i < 2; ++i) {
            bool never = false;
            if (const auto v = solve(c, !i, never)) {
                if (v->as >= 0) w.same[i] = *v;
                else if (const Node& x = pool[v->node]; x.w == 8 && x.system && !x.mixed && noisy(v->v, 8) && !texty(v->v)) { w.open[i] = false; w.hint = true; }
                else { w.know[i].push_back({v->node, {v->v}}); w.hint = heavy(n.mix); w.node = v->node; w.side = i; w.v = v->v; }
            }
            if (never) { w.open[i] = false; }
        }
        return w;
    }

    void findJunk() {
        const int n = (int)f.B.size();
        junk.assign(n, 0);
        const disasm::Disassembler dis(f.x64 ? Bitness::Bits64 : Bitness::Bits32);
        const bool posix = f.prog.image()->isUnix();
        std::unordered_map<VA, u32> bad;
        std::unordered_map<VA, u32> bytes;
        for (const auto& b : f.fn.blocks) {
            bytes[b.start] = (u32)(b.end - b.start);
            for (u32 i = 0; i < b.insnCount; ++i) {
                const auto& in = f.fn.insns[b.firstInsn + i];
                ZydisDecodedInstruction d;
                ZydisDecodedOperand o[ZYDIS_MAX_OPERAND_COUNT];
                if (in.valid() && dis.reDecode(in, d, o) && !impossible(d, o, f.x64, posix)) continue;
                bad[b.start] = (u32)(in.address - b.start);
                break;
            }
        }
        spans.assign(n, 0);
        oddAt.assign(n, 0);
        odd.assign(n, 0);
        passed.assign(n, 3);
        for (const int b : f.rpo) {
            if (const auto it = bad.find(f.B[b].start); it != bad.end()) { junk[b] = 1; oddAt[b] = it->second; }
            if (const auto it = bytes.find(f.B[b].start); it != bytes.end()) spans[b] = it->second;
        }
    }
    bool leadsToJunk(int from) const {
        std::vector<std::pair<int, u32>> todo{{from, 0}};
        std::set<int> met{from};
        for (size_t i = 0; i < todo.size() && i < 24; ++i) {
            const auto [b, far] = todo[i];
            if (junk[b] && far + oddAt[b] <= 32) return true;
            if (odd[b] || far + spans[b] > 40) continue;
            const auto& to = f.B[b].succ;
            for (size_t k = 0; k < to.size(); ++k) if ((k > 1 || passed[b] >> k & 1) && met.insert(to[k]).second) todo.push_back({to[k], far + spans[b]});
        }
        return false;
    }
    bool onlyJunk(int b, u32 far = 0, int depth = 0) const {
        if (junk[b] && far + oddAt[b] <= 32) return true;
        if (depth > 8 || far + spans[b] > 60 || f.B[b].succ.empty()) return false;
        for (const auto& s : f.B[b].st) if (s->k == SK::Call && s->e->k == EK::Call) return false;
        bool any = false;
        const auto& to = f.B[b].succ;
        for (size_t k = 0; k < to.size(); ++k) if (k > 1 || passed[b] >> k & 1) { if (!onlyJunk(to[k], far + spans[b] + 1, depth + 1)) return false; any = true; }
        return any;
    }

    void prepare() {
        findJunk();
        const int n = (int)f.B.size();
        std::vector<int> home((size_t)f.nLocs_, -1);
        wide.assign((size_t)std::max(1, f.nLocs_ - kFirstFree), 0);
        std::vector<u32> gen(n, 0), kill(n, 0);
        live.assign(n, 0);
        for (const int b : f.rpo)
            for (const auto& s : f.B[b].st) {
                const auto use = [&](const ExprPtr& e) {
                    walk(e, [&](const ExprPtr& x) {
                        if (x->k != EK::Var) return;
                        if (x->var < 16) { if (!(kill[b] >> x->var & 1)) gen[b] |= 1u << x->var; }
                        else if (x->var >= kFirstFree && home[x->var] != b) wide[x->var - kFirstFree] = 1;
                    });
                };
                use(s->e);
                use(s->addr);
                if (s->k == SK::Call && s->e->k == EK::Call) {
                    if (const analysis::Function* to = f.callee(*s->e)) { for (const Place& p : f.placesOf(*to, false)) if (p.loc >= 0 && p.loc < 16) gen[b] |= (1u << p.loc) & ~kill[b]; }
                    else for (int k = 0; k < f.abi.ints; ++k) gen[b] |= (1u << f.abi.intReg[k]) & ~kill[b];
                }
                if (s->def >= kFirstFree) home[s->def] = b;
                if (s->def >= 0 && s->def < 16) kill[b] |= 1u << s->def;
                for (const int c : s->clob) if (c < 16) kill[b] |= 1u << c;
            }
        for (bool changed = true; changed;) {
            changed = false;
            for (size_t i = f.rpo.size(); i-- > 0;) {
                const int b = f.rpo[i];
                u32 out = 0;
                for (const int t : f.B[b].succ) out |= live[t];
                const u32 at = gen[b] | (out & ~kill[b]);
                if (at != live[b]) { live[b] = at; changed = true; }
            }
        }
    }

    int select(int c, int a, int b) {
        if (a == b) return a;
        if (isC(c)) return pool[c].imm ? a : b;
        if (a < 0 || b < 0 || pool[a].w != pool[b].w || pool[a].k == NK::Flags || pool[b].k == NK::Flags || pool[a].size + pool[b].size + pool[c].size > 300) return -1;
        Node n;
        n.k = NK::Select;
        n.w = pool[a].w;
        n.a = c; n.b = a; n.c = b;
        return settle(add(n));
    }
    int merges(int b) const {
        const auto& x = f.B[b];
        if (x.term != Block::T::Branch || x.succ.size() != 2 || x.succ[0] == x.succ[1] || isTry(*x.st.back()) || isThrow(*x.st.back())) return -1;
        const auto& t = f.B[x.succ[0]];
        const int j = x.succ[1];
        return t.pred.size() == 1 && t.term == Block::T::Next && t.st.size() == 1 && t.st[0]->k == SK::Assign && t.succ.size() == 1 && t.succ[0] == j && f.B[j].pred.size() == 2 ? j : -1;
    }

    bool flood() {
        const int n = (int)f.B.size();
        in.assign(n, {});
        seen.assign(n, 0);
        edges.assign(n, {});
        folds.assign(n, 0);
        joins.clear();
        loops.assign(n, 0);
        for (const int b : f.rpo) for (const int q : f.B[b].pred) loops[b] |= f.rpoIdx[q] >= f.rpoIdx[b];
        based.assign(n, 1);
        choice.assign(n, -1);
        std::priority_queue<int, std::vector<int>, std::greater<>> todo;
        std::vector<char> queued(n, 0);
        const auto queue = [&](int b) { if (!std::exchange(queued[b], 1)) todo.push(f.rpoIdx[b]); };
        in[0].r[kRsp] = stack(0);
        seen[0] = 1;
        queue(0);
        size_t visits = 0;
        passing.assign(n, 0);
        severed.clear();
        while (!todo.empty()) {
            const int b = f.rpo[todo.top()];
            todo.pop();
            queued[b] = 0;
            if (++visits > (size_t)n * 20 + 1000 || pool.size() > 20'000'000) return false;
            if (!(visits & 255)) f.check();
            Known s = in[b];
            const Way w = leave(b, s);
            based[b] = framed(s.r[kRbp]);
            const auto& succ = f.B[b].succ;
            if (w.cond) for (int i = 0; i < 2; ++i) if (w.open[i]) passing[b] |= (u8)(1 << i);
            if (const int j = w.cond && w.open[0] && w.open[1] && w.dead < 0 ? merges(b) : -1; j >= 0) {
                const int c = tested;
                Known t = s;
                apply(t, w.know[0], w.same[0]);
                in[succ[0]] = t;
                seen[succ[0]] = 1;
                const int loc = f.B[succ[0]].st[0]->def, was = s.get(loc);
                leave(succ[0], t);
                Known out = s;
                cur = &out;
                int a = t.get(loc), z = was;
                if (z < 0 && loc < 16) z = read(loc);
                if (a >= 0 && z >= 0 && pool[a].w > pool[z].w) z = cast(z, pool[a].w, false);
                if (a >= 0 && z >= 0 && pool[z].w > pool[a].w) a = cast(a, pool[z].w, false);
                out.set(loc, select(c, a, z));
                based[b] = based[succ[0]] = framed(out.r[kRbp]);
                if (meet(j, out, b * 2)) queue(j);
                continue;
            }
            for (size_t i = 0; i < succ.size(); ++i) {
                if (!w.cond || i > 1) { Known t = s; if (meet(succ[i], t, b * 2 + (i == 1))) queue(succ[i]); continue; }
                if (!w.open[i] || w.dead == (int)i) continue;
                Known t = s;
                apply(t, w.know[i], w.same[i]);
                if (w.ranged >= 0 && w.know[i].empty() && w.same[i].as < 0) limit(t, w.ranged, w.span[i]);
                if (f.B[b].term == Block::T::Branch && i == 1 && (isTry(*f.B[b].st.back()) || isThrow(*f.B[b].st.back()))) {
                    Known bare;
                    bare.r[kRsp] = t.r[kRsp];
                    bare.r[kRbp] = t.r[kRbp];
                    t = bare;
                }
                if (meet(succ[i], t, b * 2 + (i == 1))) queue(succ[i]);
            }
        }
        for (int b = 0; b < n; ++b) if (!seen[b] || f.B[b].term != Block::T::Branch) passing[b] = strict ? passed[b] : 3;
        passed = passing;
        return true;
    }
    Way leave(int b, Known& s, bool change = false) {
        cur = &s;
        wrote.clear();
        int probe = -1, since = 99;
        auto& list = f.B[b].st;
        Way w;
        for (size_t i = 0; i < list.size(); ++i) {
            Stmt& x = *list[i];
            if (f.B[b].term == Block::T::Branch && i + 1 == list.size() && x.k == SK::Branch && !isTry(x) && !isThrow(x)) {
                st = &x;
                ExprPtr r;
                const int c = eval(x.e, change ? &r : nullptr);
                tested = c;
                w = ways(c);
                if (scrambled(c)) odd[b] = 1;
                if (strict && w.open[0] && w.open[1]) {
                    const auto& to = f.B[b].succ;
                    const bool a = odd[b] ? leadsToJunk(to[0]) : onlyJunk(to[0]), z = odd[b] ? leadsToJunk(to[1]) : onlyJunk(to[1]);
                    if (a != z) { w.dead = a ? 0 : 1; w.hint |= odd[b] && heavy(pool[c].mix); }
                }
                if (w.open[0] && w.open[1]) findKeys(c);
                if (change && r) x.e = r;
                if (change && w.node >= 0 && w.open[0] && w.open[1] && pool[c].mixed && !pool[w.node].moves) {
                    const int size = pool[w.node].w;
                    ExprPtr held;
                    for (int k = 0; k < 16 && !held; ++k) if (k != kRsp && s.r[k] >= 0 && cast(s.r[k], size, false) == w.node) held = mkVar(k, size);
                    for (const auto& [key, m] : s.m) if (!held && key >= kFirstFree && key < kSlots - (1ll << 38) && pool[m].w == size && m == w.node) held = mkVar((int)key, size);
                    if (held) x.e = mkBin(w.side ? Op::Ne : Op::Eq, held, mkConst(w.v, size), 1);
                }
                continue;
            }
            step(x, change, probe, since);
            if (change) hush(list, i);
        }
        if (f.B[b].term == Block::T::Branch) w.cond = true;
        return w;
    }

    bool framed(int n) const { return n >= 0 && pool[n].k == NK::Sp; }
    bool trace(std::vector<int> todo) {
        std::vector<char> met(f.B.size(), 0);
        for (const int b : todo) met[b] = 1;
        bool found = false;
        while (!todo.empty()) {
            const int b = todo.back();
            todo.pop_back();
            if (framed(in[b].r[kRbp])) { if (!pardoned.count(b)) { blamed.insert(b); found = true; } continue; }
            for (const int q : f.B[b].pred) if (seen[q] && !based[q] && !std::exchange(met[q], 1)) todo.push_back(q);
        }
        return found;
    }
    void settleStack() {
        std::map<i64, int> count;
        int all = 0;
        for (const int b : f.rpo) if (seen[b]) { ++all; if (framed(in[b].r[kRsp])) ++count[pool[in[b].r[kRsp]].sp]; }
        for (const auto& [at, n] : count) if (f.x64 && n * 10 > all * 6) steady = at;
    }
    bool judge() {
        bool any = false;
        for (const int b : blamed) {
            if (std::exchange(junk[b], 1)) pardoned.insert(b);
            any = true;
        }
        blamed.clear();
        return any;
    }

    static bool calls(const Stmt& s, const char* name) { return s.k == SK::Call && s.e->k == EK::Intrin && s.e->name == name; }
    void hush(std::vector<StmtPtr>& list, size_t at) {
        if (!calls(*list[at], "__writeeflags")) return;
        size_t from = at;
        while (from-- > 0 && at - from < 8) {
            const Stmt& s = *list[from];
            if (calls(s, "__readeflags")) break;
            if (s.k != SK::Store && !(s.k == SK::Assign && (s.def == kRsp || s.def == kFlags))) return;
        }
        if (from >= at || !calls(*list[from], "__readeflags")) return;
        const int sp = cur->get(kRsp), was = cur->get(list[from]->def);
        if (!framed(sp) || was < 0) return;
        const int left = cur->get(kSlots + pool[sp].sp);
        if (left != was && left != bin(Op::And, was, number(~0x100ull, ptr), ptr)) return;
        for (size_t i = from; i <= at; ++i) if (list[i]->k != SK::Assign) list[i]->dead = true;
    }

    struct Touch { int at = 0; i64 off = 0; int w = 0; bool store = false, wide = false, weak = false; };
    void prune() {
        i64 lo = 0, hi = 0;
        const int n = (int)f.B.size();
        std::vector<std::vector<Touch>> all(n);
        std::vector<Touch>* now = nullptr;
        int at = 0;
        const auto note = [&](i64 off, int w, bool store) { now->push_back({at, off, w, store, false}); lo = std::min(lo, off); hi = std::max(hi, off + w); };
        const std::function<void(const ExprPtr&)> look = [&](const ExprPtr& e) {
            if (!e) return;
            walk(e, [&](const ExprPtr& x) {
                if (x->k == EK::Call) now->push_back({at, 0, 0, false, true});
                if (x->k == EK::Intrin) {
                    bool reads = false;
                    for (const char* n : {"_Interlocked", "mem", "qmem", "str", "wcs", "__movs", "__stos", "__set", "__write"}) reads |= x->name.starts_with(n);
                    for (const auto& y : x->a) reads |= y->k != EK::Load && y->w == ptr && pool[eval(y, nullptr)].sp != kFar;
                    if (reads) now->push_back({at, 0, 0, false, true});
                }
                if (x->k != EK::Load) return;
                const Node a = pool[eval(x->a[0], nullptr)];
                if (a.k == NK::Sp && a.sp != kAnywhere) note(a.sp, x->w, false);
                else if (a.sp != kFar || lent != kFar) now->push_back({at, 0, a.sp != kFar, false, true, a.sp == kFar});
            });
        };
        for (const int b : f.rpo) {
            if (!seen[b]) continue;
            Known s = in[b];
            cur = &s;
            now = &all[b];
            int probe = -1, since = 99;
            auto& list = f.B[b].st;
            for (size_t i = 0; i < list.size(); ++i) {
                Stmt& x = *list[i];
                at = (int)i;
                if (x.dead) { if (x.k == SK::Call) { step(x, false, probe, since); } continue; }
                st = &x;
                look(x.e);
                if (x.k == SK::Store) {
                    walk(x.addr, [&](const ExprPtr& y) { if (y->k == EK::Load) look(y); });
                    const Node a = pool[eval(x.addr, nullptr)];
                    if (a.k == NK::Sp && a.sp != kAnywhere) note(a.sp, x.w ? x.w : x.e->w, true);
                } else look(x.addr);
                if ((x.k == SK::Call && x.e->k == EK::Call) || x.k == SK::Asm || x.k == SK::Ret) {
                    now->push_back({at, 0, 0, false, true});
                    const int sp = cur->get(kRsp);
                    if (!framed(sp) || pool[sp].sp == kAnywhere) return;
                    if (x.k != SK::Ret) note(pool[sp].sp, 0x20 + 24 * ptr, false);
                }
                if (x.k != SK::Branch) step(x, false, probe, since);
            }
        }
        if (hi - lo > 0x10000) return;
        const size_t words = (size_t)(hi - lo + 63) / 64;
        if (words * n > 40'000'000) return;
        std::vector<u64> lent_(words, 0);
        for (i64 k = lo; k < hi; ++k) if (lent != kFar && k >= lent) lent_[(size_t)(k - lo) / 64] |= 1ull << ((k - lo) & 63);
        for (const i64 key : keys) for (int k = 0; k < 4; ++k) if (key + k >= lo && key + k < hi) lent_[(size_t)(key + k - lo) / 64] &= ~(1ull << ((key + k - lo) & 63));
        std::vector<std::vector<u64>> live(n);
        bool loose = false;
        const auto pass = [&](int b, std::vector<u64>& on, bool drop) {
            for (size_t i = all[b].size(); i-- > 0;) {
                const Touch& t = all[b][i];
                if (t.weak && loose) continue;
                if (t.wide) { for (size_t k = 0; k < words; ++k) on[k] |= t.w ? ~0ull : lent_[k]; continue; }
                bool any = false;
                for (i64 k = t.off - lo; k < t.off - lo + t.w; ++k) {
                    u64& cell = on[(size_t)k / 64];
                    const u64 bit = 1ull << (k & 63);
                    any |= (cell & bit) != 0;
                    if (t.store) cell &= ~bit; else cell |= bit;
                }
                if (drop && t.store && !any && folded.count(t.off) && (!loose || echoed.count(f.B[b].st[t.at].get()))) f.B[b].st[t.at]->dead = true;
            }
        };
        const auto after = [&](int b) {
            std::vector<u64> on(words, 0);
            for (const int t : f.B[b].succ) if (!live[t].empty()) for (size_t k = 0; k < words; ++k) on[k] |= live[t][k];
            return on;
        };
        for (const bool again : {false, true}) {
            loose = again;
            live.assign(n, {});
            for (bool more = true; more;) {
                more = false;
                f.check();
                for (size_t i = f.rpo.size(); i-- > 0;) {
                    const int b = f.rpo[i];
                    auto on = after(b);
                    pass(b, on, false);
                    if (on != live[b]) { live[b] = std::move(on); more = true; }
                }
            }
            for (const int b : f.rpo) { auto on = after(b); pass(b, on, true); }
        }
        std::set<int> used;
        for (const int b : f.rpo)
            for (const auto& s : f.B[b].st) {
                if (s->dead) continue;
                for (const auto& e : {s->e, s->addr}) walk(e, [&](const ExprPtr& x) { if (x->k == EK::Var && x->var >= kFirstFree) used.insert(x->var); });
            }
        for (const int b : f.rpo) for (const auto& s : f.B[b].st) if (calls(*s, "__readeflags") && s->def >= kFirstFree && !used.count(s->def)) s->dead = true;
    }

    bool settleLent() {
        for (bool again = true; again;) {
            again = false;
            for (const auto& [at, sp] : kept) if (at >= lent && sp < lent) { lent = sp; again = restart = true; }
        }
        return restart;
    }
};

void Flow::untangle() {
    if (!plain_) return;
    int odd = 0;
    for (const int b : rpo) {
        if (odd > 2) break;
        for (const auto& s : B[b].st)
            walk(s->e, [&](const ExprPtr& x) {
                if (x->k == EK::Bin && !x->fp && (x->op == Op::Rol || x->op == Op::Ror)) ++odd;
                else if ((x->k == EK::Bin || x->k == EK::Flags) && x->a.size() > 1 && x->a[1]->k == EK::Const && !x->a[1]->isAddr && !x->a[1]->fp && Untangler::noisy(x->a[1]->imm, x->a[1]->w)) ++odd;
                else if (s->k == SK::Assign && x == s->e && x->k == EK::Const && !x->isAddr && !x->fp && Untangler::noisy(x->imm, x->w)) ++odd;
            });
    }
    if (odd < 3) return;
    Untangler u(*this);
    u.prepare();
    bool ok = false;
    int rounds = 0;
    if (!u.flood()) return;
    u.strict = true;
    u.settleStack();
    u.lent = kFar;
    u.kept.clear();
    u.keys.clear();
    u.open.clear();
    for (; rounds < 24 && !ok; ++rounds) {
        u.restart = false;
        if (!u.flood()) return;
        ok = !u.judge();
        ok &= !u.settleLent();
        if (rounds == 18) u.lent = kAnywhere;
    }
    if (!ok) return;
    int hints = 0, learned = 0;
    for (const int b : rpo) {
        if (!u.seen[b]) continue;
        Known s = u.in[b];
        const auto w = u.leave(b, s);
        if (!w.cond) continue;
        if (!w.open[0] || !w.open[1]) hints += w.hint;
        if ((!w.open[0] || !w.open[1]) && !w.hint) {
            u8 mix = 0;
            for (const auto& x : B[b].st)
                walk(x->e, [&](const ExprPtr& y) {
                    if (y->k != EK::Bin || y->fp) return;
                    if (y->op == Op::Rol || y->op == Op::Ror) mix |= 1;
                    if (y->a[1]->k == EK::Const && !y->a[1]->isAddr) mix |= Untangler::mixOf(y->op, y->a[1]->imm, y->w);
                });
            hints += std::popcount(mix) > 1;
        }
        if (w.open[0] && w.open[1] && w.hint) for (int i = 0; i < 2; ++i) for (const auto& k : w.know[i]) learned += k.second.size() == 1;
    }
    if (!hints && !learned) return;
    for (const int b : rpo) {
        if (!u.seen[b]) continue;
        Known s = u.in[b];
        const auto w = u.leave(b, s, true);
        if (w.dead >= 0 && B[b].succ.size() == 2) {
            const int gone = B[b].succ[w.dead], out = newBlock(B[gone].start);
            jumpOut(out, B[gone].start, B[gone].start);
            B[out].pred.push_back(b);
            B[b].succ[w.dead] = out;
            B[gone].pred.erase(std::find(B[gone].pred.begin(), B[gone].pred.end(), b));
            u.seen.push_back(0);
            continue;
        }
        if (!w.cond || (w.open[0] && w.open[1])) continue;
        const int keep = w.open[0] ? 0 : 1;
        if (B[b].succ.size() != 2) continue;
        const int gone = B[b].succ[1 - keep], stay = B[b].succ[keep];
        B[b].st.pop_back();
        B[b].term = Block::T::Next;
        B[b].succ = {stay};
        B[gone].pred.erase(std::find(B[gone].pred.begin(), B[gone].pred.end(), b));
    }
    for (const int b : rpo) {
        auto& list = B[b].st;
        const auto end = std::find_if(list.begin(), list.end(), [](const StmtPtr& s) { return s->noret && s->k == SK::Call && s->e->k == EK::Call; });
        if (end == list.end() || B[b].term == Block::T::Stop || B[b].term == Block::T::Switch || (B[b].term == Block::T::Branch && (isTry(*list.back()) || isThrow(*list.back())))) continue;
        list.erase(end + 1, list.end());
        for (const int t : B[b].succ) if (const auto at = std::find(B[t].pred.begin(), B[t].pred.end(), b); at != B[t].pred.end()) B[t].pred.erase(at);
        B[b].succ.clear();
        B[b].term = Block::T::Stop;
    }
    computeGraph();
    u.prune();
    for (const int b : rpo) std::erase_if(B[b].st, [](const StmtPtr& s) { return s->dead; });
}

}
