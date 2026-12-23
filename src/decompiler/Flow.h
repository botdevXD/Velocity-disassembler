#pragma once
#include "analysis/Abi.h"
#include "analysis/Program.h"
#include "decompiler/Ir.h"
#include "decompiler/Lifter.h"
#include "decompiler/Proto.h"
#include "decompiler/Types.h"
#include <array>
#include <atomic>
#include <functional>
#include <map>
#include <set>
#include <unordered_map>
#include <vector>

namespace velocity_dism::decomp {

struct Phi {
    int              def = -1;
    std::vector<int> args;
    bool             dead = false;
};

struct Block {
    enum class T : u8 { Next, Branch, Switch, Ret, Stop };
    VA                       start = 0;
    T                        term  = T::Stop;
    std::vector<int>         succ, pred;
    std::vector<Phi>         phis;
    std::vector<ir::StmtPtr> st;
    std::vector<std::pair<i64, int>> cases;
    int                      other = -1;
    bool                     gone = false;
    bool                     keep = false, apart = false;
    std::vector<int>         tries;
};

struct Trap {
    const analysis::Guard* guard = nullptr;
    int                    handler = -1;
    int                    parent = -1;
    std::vector<int>       around;
};

bool isTry(const ir::Stmt& s);
bool isThrow(const ir::Stmt& s);
bool isCaught(const ir::Stmt& s);


enum class DK : u8 { Entry, Stmt, Phi, Undef };

struct SsaVar {
    int       loc = 0;
    DK        k   = DK::Undef;
    int       blk = 0;
    ir::Stmt* st  = nullptr;
    int       phi = -1;
    u8        demand = 0, natural = 0;
};

struct Slot {
    i64  off = 0;
    int  w   = 0;
    bool taken = false;
    bool local = false;
    bool text = false;
    int  loc = -1;
};

struct LoopInfo {
    int              header = -1, parent = -1, depth = 1;
    std::vector<int> body;
};

struct Place {
    int  loc = -1, alt = -1;
    i64  off = 0;
    int  w = 0;
    bool fp = false;
};

class Flow {
public:
    struct Stopped {};
    struct TooBig {};
    Flow(const analysis::Program& prog, const analysis::Function& fn, const std::atomic<bool>* stop = nullptr);
    void run();

    const analysis::Program&  prog;
    const analysis::Function& fn;
    const analysis::Abi&      abi;
    const int  ptr;
    const bool x64;
    const std::optional<Proto> proto;
    const Types                types;

    struct Object { Ty type; std::string name; u64 size = 0; bool whole = false; };
    std::map<i64, Object> objects;
    const analysis::Function* callee(const ir::Expr& call) const;

    std::vector<Block>    B;
    std::vector<Trap>     traps;
    std::vector<SsaVar>   V;
    std::map<i64, Slot>   slots;
    i64                   minSp = 0;
    bool                  hasFrame = false;
    i64                   alignedSp = 0;
    i64                   frameOff = 0;
    bool                  returnsValue = false, returnsFp = false;
    int                   resultVar = -1;
    int                   returnWidth = 0;

    int  cls(int v) const;
    int  argIndex(int v) const;
    int  argIndexOfSlot(i64 off) const;
    std::map<i64, i64> rebased;
    int  ownArgs() const;
    int  regArgs() const { return (int)regs_.size(); }
    const std::vector<Place>& places() const { return regs_; }
    const Slot* slotAt(i64 off) const;

    std::vector<int> rpo, rpoIdx, idom, loopOf;
    std::vector<LoopInfo> loops;
    void computeGraph();
    bool dominates(int a, int b) const;
    bool inLoop(int blk, int loop) const;

private:
    void check() const { if (stop_ && *stop_) throw Stopped{}; }
    const std::atomic<bool>* stop_;

    struct RegState { u8 k = 0; i64 v = 0; };
    using State = std::array<RegState, 16>;
    struct CallInfo { i64 sp = 0; std::vector<Place> args; int stack = 0, fixed = -1; bool known = false, typed = false; std::set<i64> stored; };

    void build();
    void emit(const analysis::Function& f, Lifter& lifter, const std::vector<char>& live, std::unordered_map<VA, int>& at, const std::function<bool(int, VA)>& leave);
    void addTraps(std::unordered_map<VA, int>& at, const std::vector<int>& back);
    std::vector<int> closes_;
    std::vector<char> starts_;
    void placeGates(std::vector<std::vector<int>>& holds, std::vector<char>& calls, std::vector<char>& faults);
    void dropThrows();
    void shape();
    std::vector<std::vector<int>> ghosts_;
    struct Carry { int pushes = 0; std::set<i64> stored; std::map<i64, i64> given; };
    std::vector<Carry> carry_;
    int  newBlock(VA start);
    void link(int from, int to);
    void hoistFlagLoads();
    void stackPass();
    ir::ExprPtr onStack(const ir::ExprPtr& e, const State& s) const;
    void transfer(int b, State& s, bool rewrite);
    void collectSlots();
    void placeObjects();
    void toSlots();
    void attachArgs();
    void splitReturns();
    bool prepareCall(ir::Stmt& s) const;
    std::optional<std::string> formatKinds(const ir::ExprPtr& fmt) const;
    void sysvArgs(ir::Stmt& s, const CallInfo& c, int b, const char* symbol);

    void buildSsa();
    void indexStmts();
    void collectUses();
    void naturalWidths();
    void propagate();
    ir::ExprPtr prop(const ir::ExprPtr& e, ir::Stmt* at);
    ir::ExprPtr phiValue(int v, int depth = 0) const;
    ir::ExprPtr resolveCond(ir::CC cc, int flagVar, int depth);
    void trimArgs();
    void decideReturn();
    struct Span {
        signed char lo = 2, hi = 0;
        int top() const { return lo ? hi : 0; }
    };
    std::vector<Span> reaching(const std::function<int(int)>& leaf) const;
    std::vector<Span> floatGrades() const;
    std::vector<Span> undef_;
    void findUndef();
    void recoverDivision();
    ir::ExprPtr divide(const ir::ExprPtr& e, int depth = 0);
    ir::ExprPtr divideNode(const ir::ExprPtr& e, bool inner);
    ir::ExprPtr pair64(const ir::ExprPtr& hi, const ir::ExprPtr& lo, int depth = 0);
    bool sameValue(const ir::ExprPtr& a, const ir::ExprPtr& b) const { return ir::equal(origin(a), origin(b)); }
    void findWideReturn();
    void mergePhis();
    ir::ExprPtr look(const ir::ExprPtr& e) const;
    ir::ExprPtr origin(const ir::ExprPtr& e) const;
    ir::ExprPtr narrowLane(const ir::ExprPtr& e, int w, bool fp) const;
    struct Magic { ir::ExprPtr x; u64 m = 0; bool plus = false; int k = 0; bool s = false; int w = 4; };
    bool magic(const ir::ExprPtr& e, Magic& g, int depth = 0) const;
    bool multiple(const ir::ExprPtr& e, ir::ExprPtr& q, u64& c, int depth = 0) const;
    void demand();
    ir::ExprPtr fix(const ir::ExprPtr& e, int d);
    void webs();
    bool webSafe(const ir::Stmt* def, const ir::Stmt* use, int v);
    template <class F> bool between(const ir::Stmt* d, const ir::Stmt* s, F&& ok);
    bool mayAlias(const ir::ExprPtr& a, int wa, const ir::ExprPtr& b, int wb) const;
    bool canMove(const ir::Stmt* d, const ir::Stmt* s, const ir::ExprPtr& e);
    void inlineSingle();
    void replaceVar(ir::Stmt* s, int v, const ir::ExprPtr& by);
    struct Piece { int idx = 0; i64 off = 0; int w = 0; u8 b[16] = {}; VA from = 0; };
    struct Pieces { int kind = 0; ir::ExprPtr base; std::vector<Piece> all; };
    bool bytesOf(const ir::ExprPtr& e, int w, u8* out, VA& from, int blk, int depth = 0) const;
    std::optional<u64> valueOnPath(int v, int w, int blk) const;
    bool constantAt(const ir::ExprPtr& addr) const;
    void joinCopies();
    void joinPieces(int b, Pieces& g);
    std::map<i64, int> spots_;
    bool isUndef(int v) const { return undef_[v].lo == 0; }
    void leaveSsa();
    void dropUnused();
    bool dropDead();
    void simplifyGraph();
    int  freshVar(int loc);
    bool escaped(i64 off) const;

    template <class F> void eachStmt(F&& f) {
        for (int b : rpo) for (auto& s : B[b].st) if (!s->dead) f(*s, b);
    }

    std::vector<Place> placesOf(const analysis::Function& f, bool all) const;
    std::vector<Place> regs_;
    std::vector<int> stackArgNo_;
    bool wideRet_ = false;
    mutable std::vector<const ir::Stmt*> lookedAt_;
    bool floatRet_ = false;
    int nLocs_ = 0, entry_ = 0;
    std::unordered_map<int, int> slotArg_;
    std::unordered_map<const ir::Stmt*, CallInfo> calls_;
    std::map<i64, Ty> hints_;
    std::set<i64> taken_, bare_;
    const ir::Stmt* at_ = nullptr;
    std::map<i64, bool> loaded_;
    std::vector<std::vector<ir::Stmt*>> uses_;
    std::vector<int> phiUses_, web_, webSize_, cls_;
    std::vector<int> dfsIn_, dfsOut_, stamp_;
    int stampId_ = 0;
    std::map<std::pair<int, int>, int> condPhis_;
};

}
