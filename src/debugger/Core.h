#pragma once
#include "debugger/Debugger.h"
#include "debugger/Remote.h"
#include "disasm/Disassembler.h"
#include <condition_variable>
#include <functional>
#include <map>
#include <mutex>
#include <set>
#include <thread>
#ifdef __linux__
#include <csignal>
#include <sys/user.h>
#endif

namespace velocity_dism::debugger {

std::string lower(std::string s);
std::string fileOf(const std::string& path);
std::string hex(u64 v);

inline constexpr u32 kTrap = 0x100, kResume = 0x10000;

#if defined(_WIN32)
struct Native {
    void* h = nullptr;
    bool  stray = false;
};
#elif defined(__linux__) && defined(__x86_64__)
struct Native {
    user_regs_struct       regs{};
    bool                   loaded = false, changed = false;
    bool                   stopped = false, group = false, deliver = false, step = false, hit = false, stuck = false, gone = false, armed = false, stray = false;
    int                    status = 0, signal = 0;
    u64                    lifted = 0;
    std::vector<siginfo_t> later;
};
#else
struct Native {};
#endif

struct Task : Native {
    u64  start = 0, block = 0;
    std::string name;
    u64  skip = 0;
    bool stepping = false, tracing = false, pushed = false;
    Go   how = Go::Into;
    Debugger::Ranges line;
    bool inside(u64 at) const;
};

struct Debugger::Impl {
    using Lock = std::unique_lock<std::mutex>;
    using Work = std::function<void()>;

    struct Temp { u64 address = 0; u32 thread = 0; u64 sp = 0; Why why = Why::Step; bool trace = false; };
    struct Command { Go go = Go::Continue; u32 thread = 0; u64 to = 0; Ranges line; };
    struct Spot { u64 ip = 0, sp = 0; };

    static std::unique_ptr<Impl> create();
    virtual ~Impl() = default;

    mutable std::mutex      mutex;
    std::condition_variable wake, ready;
    std::thread             worker;

    Options  options;
    Identity identity;
    u64      chosen = 0;

    State state = State::None;
    u64   changes = 0, stops = 0;
    Stop  stop;
    bool  live = false;
    u32   pid = 0, mainThread = 0;
    bool  x64 = true, isAttached = false;
    std::optional<u32> exit;

    std::map<u32, Task>  tasks;
    std::vector<Module>  modules;
    std::map<u64, Names> exports;

    std::vector<Breakpoint> points;
    int                     nextId = 1;
    std::map<u64, u8>       planted;
    std::set<u64>           removed;
    std::vector<Temp>       temps;
    u64                     hook = 0;

    std::optional<Command> command;
    bool wantPause = false, wantKill = false, wantDetach = false;

    std::vector<std::string> lines;
    size_t                   dropped = 0;

    struct Began { bool done = false; std::string err; } began;

    virtual void   run(Launch what) = 0;
    virtual size_t rawRead(u64 at, void* out, size_t n) const = 0;
    virtual bool   rawWrite(u64 at, const void* from, size_t n) = 0;
    virtual std::string lastError() const = 0;
    virtual bool   lifted(u64 at) const = 0;
    virtual void   arm(const std::vector<Breakpoint*>& all) = 0;
    virtual Spot   spot(u32 id) = 0;
    virtual void   beginStep(u32 id, Task& t) = 0;
    virtual void   cancelStep(u32 id, Task& t) = 0;
    virtual void   passOver(u32 id) = 0;
    virtual void   idle(Lock& lock) = 0;
    virtual void   finish() = 0;
    virtual std::optional<Registers> registersOf(u32 id) = 0;
    virtual bool   change(u32 id, int index, u64 value, std::string& err) = 0;
    virtual std::vector<Thread> threadsNow() = 0;
    virtual bool   same(const Module& m) const = 0;
    virtual Names  namesOf(const Module& m) const = 0;
    virtual std::vector<Frame>   frames(const Registers& now, size_t most) const = 0;
    virtual std::optional<Frame> caller(const Registers& now) const = 0;
    virtual void quiet() {}
    virtual void refresh() {}
    virtual bool waits(u32) { return false; }
    virtual void nudge() { wake.notify_all(); }
    virtual void onWorker(Lock&, const Work& work) { work(); }
    virtual bool console() const { return false; }
    virtual void type(const std::string&) {}

    bool   busy() const { return command || wantKill || wantDetach; }
    void   note(const std::string& s);
    size_t read(u64 at, void* out, size_t n) const;
    Reader reader() const { return [this](u64 at, void* out, size_t n) { return read(at, out, n); }; }
    std::string where(u64 address) const;
    std::string nameOf(u64 address);
    const Module* programModule() const;
    void pickProgram();
    void resolve();
    void replant();
    std::vector<Breakpoint*> watches();

    bool instructionAt(u64 at, disasm::Instruction& insn) const;
    static bool repeats(const disasm::Instruction& i);
    static bool leavesProgram(const disasm::Instruction& i);
    static bool pushesFlags(const disasm::Instruction& i);

    void forget();
    void prepareStep(u32 id);
    void stepOver(u32 id, bool trace);
    void lineOn(u32 id);
    void traceOn(u32 id);
    void prepare(const Command& c);
    void disarm();
    Command stopHere(Lock& lock, Stop s);
    bool arrived(u32 id, Task& t, u64 at, Stop& s, Lock& lock);
    bool watched(u32 id, u64 six, Stop& s, Lock& lock);
    bool stepDone(u32 id, Task& t, Stop& s, Lock& lock);
    void unpush(Task& t, u64 sp);
    void ended();
};

}
