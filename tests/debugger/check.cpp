#include "debugger/Debugger.h"
#include "debugger/Remote.h"
#include "disasm/Disassembler.h"
#include <windows.h>
#include <algorithm>
#include <chrono>
#include <cstdio>
#include <cstring>
#include <map>
#include <string>

using namespace velocity_dism;
using namespace velocity_dism::debugger;

static int g_bad = 0, g_done = 0;
static std::string g_doing;
static bool need(bool ok, const std::string& what) {
    ++g_done;
    if (!ok) { ++g_bad; std::printf("  FAILED: %s: %s\n", g_doing.c_str(), what.c_str()); }
    return ok;
}

static std::wstring wide(const std::string& s) { return std::wstring(s.begin(), s.end()); }
static std::string  hex(u64 v) { char b[24]; std::snprintf(b, sizeof b, "%llX", (unsigned long long)v); return b; }

struct Run {
    Debugger    d;
    std::string path;
    bool        x64 = true;
    std::map<std::string, u32> at;
    u64         base = 0;

    explicit Run(const std::string& p) : path(p) {}

    bool start(const std::string& arguments, StopAt stop = StopAt::Entry) {
        Options o;
        o.stopAt = stop;
        d.setOptions(o);
        Launch l;
        l.path = wide(path);
        l.arguments = wide(arguments);
        l.program.file = path.substr(path.find_last_of("\\/") + 1);
        std::string err;
        const bool on = d.start(l, err);
        if (!need(on, "it doesn't start: " + err)) return false;
        if (stop == StopAt::Nowhere) return true;
        if (!stopped(stop == StopAt::Entry ? Why::Entry : Why::System)) return false;
        learn();
        return true;
    }
    void learn() {
        x64 = d.x64();
        const auto m = d.program();
        if (!need(m.has_value(), "the program isn't among the modules")) return;
        base = m->base;
        Headers h;
        const Reader read = [&](u64 a, void* to, size_t n) { return d.read(a, to, n); };
        if (need(readHeaders(read, base, h), "no headers")) for (const auto& [rva, name] : readExports(read, base, h)) at[name[0] == '_' ? name.substr(1) : name] = rva;
        need(at.count("leaf") && at.count("g_value"), "the exports are missing");
    }
    bool idle(int ms = 8000) {
        for (int i = 0; i < ms && d.state() == State::Running; ++i) Sleep(1);
        return d.state() != State::Running;
    }
    bool stopped(Why why, u64 address = 0) {
        if (!need(idle(), "it doesn't stop")) return false;
        const Stop s = d.stop();
        if (!need(d.state() == State::Stopped, "it ended instead of stopping, code " + std::to_string(d.exitCode().value_or(0)))) return false;
        return need(s.why == why && (!address || s.address == address), "stopped for " + std::to_string((int)s.why) + " at " + d.nameOf(s.address) + ", expected " + std::to_string((int)why) + " at " + (address ? d.nameOf(address) : "anywhere") + " " + s.text);
    }
    bool ended(u32 code) {
        if (!need(idle(), "it doesn't end")) return false;
        const auto got = d.exitCode();
        return need(d.state() == State::None && got == code, "ended with " + (got ? std::to_string((int)*got) : std::string("nothing")) + ", expected " + std::to_string((int)code));
    }
    u64 to(const std::string& name) const { const auto i = at.find(name); return i == at.end() ? 0 : base + i->second; }
    int stopAt(const std::string& name, Kind kind = Kind::Code, int size = 1) {
        std::string err;
        const int id = d.add({"", at.at(name)}, kind, size, err);
        need(id != 0, "no breakpoint at " + name + ": " + err);
        return id;
    }
    Registers now() { return d.registers(d.stop().thread).value_or(Registers{}); }
    u64 argument(int i) {
        const Registers r = now();
        if (x64) return (u32)r.general[i == 0 ? 1 : 2];
        u32 v = 0;
        d.read(r.general[kSp] + 4 + i * 4, &v, 4);
        return v;
    }
    int value(const std::string& name) { int v = 0; d.read(to(name), &v, 4); return v; }
    bool insn(u64 address, disasm::Instruction& out) {
        u8 b[16] = {};
        const size_t n = d.read(address, b, sizeof b);
        return n && disasm::Disassembler(x64 ? Bitness::Bits64 : Bitness::Bits32).decode(address, b, n, out);
    }
    u64 hits(int id) { for (const Breakpoint& b : d.breakpoints()) if (b.id == id) return b.hits; return 0; }
};

static int leafOf(int a, int b) { return (a * 3 + b) ^ 0x55; }
static int outerOf(int a) { int s = 0; for (int i = 0; i < 3; ++i) s += leafOf(a + i, a + i) + 1; return s; }
static const int kPlain = outerOf(4) + 8 + 7;

static void starting(const std::string& path) {
    g_doing = "start";
    {
        Run r(path);
        if (!r.start("plain")) return;
        const auto m = r.d.program();
        const Registers now = r.now();
        need(now.ip == m->entry && r.d.stop().address == m->entry, "it isn't at the entry point");
        need(m->x64 == r.x64 && m->size > 0x1000, "wrong module");
        u8 first = 0;
        r.d.read(m->entry, &first, 1);
        need(first != 0xCC, "the breakpoint byte shows up");
        size_t mains = 0, current = 0;
        for (const Thread& t : r.d.threads()) { mains += t.main; current += t.current; need(t.ip != 0 && t.block != 0, "a thread without an address"); }
        need(mains == 1 && current == 1, "wrong threads");
        need(r.d.modules().size() >= 2, "no other modules");
        r.d.go(Go::Continue);
        r.ended(kPlain);
        need(!r.d.registers(1) && r.d.threads().empty() && r.d.modules().empty(), "something is left after the end");
    }
    { Run r(path); if (r.start("plain", StopAt::System)) { need(r.d.stop().address != r.d.program()->entry, "that is the entry"); r.d.go(Go::Continue); r.ended(kPlain); } }
    { Run r(path); if (r.start("plain", StopAt::Nowhere)) r.ended(kPlain); }
    { Run r(path); if (r.start("arguments \"a b\" c", StopAt::Nowhere)) r.ended(44); }
    {
        Run r(path);
        for (int i = 0; i < 3; ++i) if (r.start("plain")) { if (i == 1) r.d.kill(); else r.d.go(Go::Continue); if (i == 1) need(r.idle() && r.d.state() == State::None, "it can't be ended"); else r.ended(kPlain); }
    }
    Debugger d;
    std::string err;
    need(!d.start({L"C:\\nothing here.exe"}, err) && !err.empty(), "a file that isn't there starts");
    Launch gone;
    gone.process = 0xFFFFFFF0;
    err.clear();
    need(!d.start(gone, err) && !err.empty() && d.state() == State::None, "a process that isn't there");
    std::printf("  start: entry %s\n", err.c_str());
}

static void breakpoints(const std::string& path) {
    g_doing = "breakpoints";
    Run r(path);
    for (int round = 0; round < 2; ++round) {
        if (!r.start("plain")) return;
        const int id = round ? r.d.breakpoints()[0].id : r.stopAt("leaf");
        for (int i = 0; i < 3; ++i) {
            r.d.go(Go::Continue);
            if (!r.stopped(Why::Breakpoint, r.to("leaf"))) return;
            need(r.d.stop().breakpoint == id, "another breakpoint");
            need((int)r.argument(0) == 4 + i, "the argument is " + std::to_string(r.argument(0)));
            u8 first = 0;
            r.d.read(r.to("leaf"), &first, 1);
            need(first != 0xCC, "the breakpoint byte shows up");
        }
        r.d.go(Go::Continue);
        r.ended(kPlain);
        need(r.hits(id) == 3u * (round + 1), "wrong number of hits");
        need(r.d.breakpoints()[0].address == 0, "an address without a program");
    }
    if (!r.start("plain")) return;
    const int id = r.d.breakpoints()[0].id;
    r.d.enable(id, false);
    const int two = r.stopAt("answer");
    r.d.go(Go::Continue);
    r.stopped(Why::Breakpoint, r.to("answer"));
    r.d.remove(two);
    r.d.go(Go::Continue);
    r.ended(kPlain);

    if (!r.start("plain")) return;
    r.d.enable(id, true);
    r.d.go(Go::Continue);
    r.stopped(Why::Breakpoint, r.to("leaf"));
    r.d.remove(id);
    std::string err;
    const Registers now = r.now();
    if (r.x64) need(r.d.setRegister(r.d.stop().thread, 1, 100, err), err);
    else { const u32 v = 100; need(r.d.write(now.general[kSp] + 4, &v, 4, err), err); }
    r.d.runTo(r.to("answer"));
    r.stopped(Why::RunTo, r.to("answer"));
    r.d.go(Go::Continue);
    r.ended(kPlain - leafOf(4, 4) + leafOf(100, 4));

    if (!r.start("plain")) return;
    u8 old = 0;
    r.d.read(r.to("answer"), &old, 1);
    r.stopAt("answer");
    const u8 fresh[] = {0xB8, 0x2A, 0, 0, 0, 0xC3};
    need(r.d.write(r.to("answer"), fresh, sizeof fresh, err), err);
    u8 back[6] = {};
    r.d.read(r.to("answer"), back, 6);
    need(!std::memcmp(back, fresh, 6), "the written bytes read back differently");
    r.d.go(Go::Continue);
    r.stopped(Why::Breakpoint, r.to("answer"));
    r.d.go(Go::Continue);
    r.ended(kPlain - 7 + 42);
    need(!r.d.add({"", 0x1001}, Kind::Write, 4, err) && !err.empty(), "a crooked address is taken");
}

static void stepping(const std::string& path) {
    g_doing = "steps";
    Run r(path);
    if (!r.start("plain")) return;
    const int id = r.stopAt("outer");
    r.d.go(Go::Continue);
    if (!r.stopped(Why::Breakpoint, r.to("outer"))) return;
    size_t steps = 0, frames = 0;
    std::vector<u64> back;
    u64 want = 0;
    const u64 top = r.now().general[kSp];
    const size_t word = r.x64 ? 8 : 4;
    { u64 v = 0; r.d.read(top, &v, word); back.push_back(v); want = v; }
    std::vector<u64> slots{top};
    while (!slots.empty() && steps < 3000) {
        const Registers now = r.now();
        disasm::Instruction i;
        if (!need(r.insn(now.ip, i), "no instruction at " + hex(now.ip))) return;
        const auto stack = r.d.stack(r.d.stop().thread);
        const bool same = stack.size() > back.size() && stack[0].ip == now.ip;
        bool right = same;
        for (size_t k = 0; same && k < back.size(); ++k) right &= stack[k + 1].ip == back[back.size() - 1 - k];
        if (!need(right, "wrong call stack at " + r.d.nameOf(now.ip) + ": " + (stack.size() > 1 ? r.d.nameOf(stack[1].ip) : "nothing") + ", expected " + r.d.nameOf(back.back()))) return;
        frames += back.size();
        r.d.go(Go::Into);
        if (!r.stopped(Why::Step)) return;
        ++steps;
        const u64 next = r.now().ip;
        const u64 after = now.ip + i.length;
        if (i.isCall()) { back.push_back(after); slots.push_back(r.now().general[kSp]); need(!i.hasTarget || i.targetIndirect || next == i.target, "a call went to " + hex(next)); }
        else if (i.isReturn()) { need(next == back.back(), "a return went to " + hex(next)); back.pop_back(); slots.pop_back(); }
        else if (i.isUncondJump()) need(!i.hasTarget || i.targetIndirect || next == i.target, "a jump went to " + hex(next));
        else if (i.isCondJump()) need(next == i.target || next == after, "a branch went to " + hex(next));
        else if (i.category == ZYDIS_CATEGORY_STRINGOP) need(next == after || next == now.ip, "a copy went to " + hex(next));
        else need(next == after, "a step went from " + hex(now.ip) + " to " + hex(next));
        need(!(r.now().flags & 0x100), "the trap flag is still there");
    }
    need(r.now().ip == want && (r.x64 ? (int)(u32)r.now().general[0] : (int)r.now().general[0]) == outerOf(4), "the result of outer is wrong");
    r.d.go(Go::Continue);
    r.ended(kPlain);
    std::printf("  steps: %zu single steps, %zu frames compared\n", steps, frames);

    if (!r.start("plain")) return;
    r.d.enable(id, false);
    const int deep = r.stopAt("fib");
    r.d.go(Go::Continue);
    r.stopped(Why::Breakpoint, r.to("fib"));
    r.d.enable(deep, false);
    const u64 sp = r.now().general[kSp];
    size_t overs = 0;
    for (disasm::Instruction i; overs < 200; ++overs) {
        const u64 ip = r.now().ip;
        if (!r.insn(ip, i)) break;
        if (i.isReturn()) break;
        r.d.go(Go::Over);
        if (!r.stopped(Why::Step)) return;
        if (i.isCall()) need(r.now().ip == ip + i.length && r.now().general[kSp] <= sp, "stepping over a recursive call ends in another one");
    }
    need((int)(u32)r.now().general[0] == 8 && r.now().general[kSp] == sp, "fib gives " + std::to_string((u32)r.now().general[0]) + " after " + std::to_string(overs) + " steps");
    r.d.go(Go::Continue);
    r.ended(kPlain);

    if (!r.start("plain")) return;
    const int in = r.stopAt("leaf");
    r.d.go(Go::Continue);
    r.stopped(Why::Breakpoint, r.to("leaf"));
    r.d.remove(in);
    for (int k = 0; k < 3; ++k) r.d.go(Go::Into), r.idle();
    for (const char* name : {"middle", "outer"}) {
        const auto stack = r.d.stack(r.d.stop().thread);
        r.d.go(Go::Out);
        if (!r.stopped(Why::Step)) return;
        need(stack.size() > 1 && r.now().ip == stack[1].ip, "stepping out ends at " + r.d.nameOf(r.now().ip));
        need(r.d.nameOf(r.now().ip).find(name) != std::string::npos, "that isn't " + std::string(name) + " but " + r.d.nameOf(r.now().ip));
    }
    r.d.go(Go::Continue);
    r.ended(kPlain);

    if (!r.start("plain")) return;
    const int line = r.stopAt("outer");
    r.d.go(Go::Continue);
    r.stopped(Why::Breakpoint, r.to("outer"));
    r.d.remove(line);
    std::vector<u64> all;
    disasm::Instruction one;
    for (u64 a = r.to("outer"); r.insn(a, one); a += one.length) { all.push_back(a); if (one.isReturn()) break; }
    const Debugger::Ranges whole{{all.front(), all[all.size() / 2]}, {all[all.size() / 2], all.back()}};
    r.d.go(Go::Over, 0, whole);
    if (r.stopped(Why::Step)) need(r.now().ip == all.back(), "the line ends at " + r.d.nameOf(r.now().ip));
    r.d.go(Go::Continue);
    r.ended(kPlain);
    if (!r.start("plain")) return;
    const int again = r.stopAt("outer");
    r.d.go(Go::Continue);
    r.stopped(Why::Breakpoint, r.to("outer"));
    r.d.remove(again);
    r.d.go(Go::Into, 0, whole);
    if (r.stopped(Why::Step)) need(r.now().ip == r.to("middle"), "stepping into the line ends at " + r.d.nameOf(r.now().ip));
    r.d.go(Go::Continue);
    r.ended(kPlain);

    if (!r.start("copies")) return;
    r.stopAt("copied");
    r.d.go(Go::Continue);
    r.stopped(Why::Breakpoint, r.to("copied"));
    bool copied = false;
    for (int k = 0; k < 60 && !copied; ++k) {
        disasm::Instruction i;
        const u64 ip = r.now().ip;
        r.insn(ip, i);
        copied = i.category == ZYDIS_CATEGORY_STRINGOP;
        r.d.go(Go::Over);
        if (!r.stopped(Why::Step)) return;
        if (copied) need(r.now().ip == ip + i.length && (u32)r.now().general[1] == 0, "the copy isn't done after one step");
    }
    need(copied, "no copy found");
    const int flags = r.stopAt("flagged");
    r.d.go(Go::Continue);
    r.stopped(Why::Breakpoint, r.to("flagged"));
    r.d.remove(flags);
    for (int k = 0; k < 40 && r.d.nameOf(r.now().ip).find("flagged") != std::string::npos; ++k) { r.d.go(Go::Into); if (!r.stopped(Why::Step)) return; }
    r.d.go(Go::Continue);
    r.ended('t');
}

static void watching(const std::string& path) {
    g_doing = "watches";
    Run r(path);
    if (!r.start("values")) return;
    const int id = r.stopAt("g_value", Kind::Write, 4);
    for (int i = 1; i <= 5; ++i) {
        r.d.go(Go::Continue);
        if (!r.stopped(Why::Watch)) return;
        need(r.value("g_value") == i * 10, "the value is " + std::to_string(r.value("g_value")));
        need(r.d.nameOf(r.d.stop().address).find("setValue") != std::string::npos, "written by " + r.d.nameOf(r.d.stop().address));
    }
    r.d.remove(id);
    const int read = r.stopAt("g_value", Kind::Access, 4);
    r.d.go(Go::Continue);
    r.stopped(Why::Watch);
    need(r.d.nameOf(r.d.stop().address).find("getValue") != std::string::npos, "read by " + r.d.nameOf(r.d.stop().address));
    r.d.remove(read);
    const int run = r.stopAt("answer", Kind::Execute);
    r.d.go(Go::Continue);
    r.stopped(Why::Breakpoint, r.to("answer"));
    r.d.go(Go::Into);
    r.stopped(Why::Step);
    r.d.go(Go::Continue);
    r.ended(57);
    need(r.hits(id) == 0 && r.hits(run) == 1, "wrong hits");
    if (!r.start("plain")) return;
    std::string err;
    for (const char* name : {"leaf", "middle", "outer"}) r.stopAt(name, Kind::Execute);
    need(!r.d.add({"", r.at["fib"]}, Kind::Execute, 1, err) && !err.empty(), "a fifth hardware breakpoint");
    std::map<std::string, int> seen;
    for (int i = 0; i < 40; ++i) { r.d.go(Go::Continue); if (!r.idle() || r.d.state() == State::None) break; ++seen[r.d.nameOf(r.d.stop().address)]; }
    need(seen.size() == 4, "not all of them hit");
    for (const auto& [name, n] : seen) need(n == (name.find("leaf") != std::string::npos || name.find("middle") != std::string::npos ? 3 : 1), name + " hit " + std::to_string(n) + " times");
    r.ended(kPlain);
}

static void exceptions(const std::string& path) {
    g_doing = "exceptions";
    Run r(path);
    if (r.start("raising")) {
        r.d.go(Go::Continue);
        if (r.stopped(Why::Exception)) {
            const Stop s = r.d.stop();
            need(s.code == 0xC0000005 && !s.last && r.d.nameOf(s.address).find("raising") != std::string::npos, "wrong exception: " + s.text);
            r.d.go(Go::Continue);
        }
        r.ended(300 + 10 + 2);
    }
    if (r.start("raising")) {
        r.d.go(Go::Continue);
        r.stopped(Why::Exception);
        disasm::Instruction i;
        std::string err;
        need(r.insn(r.now().ip, i) && r.d.setRegister(r.d.stop().thread, kIp, r.now().ip + i.length, err), "can't move on: " + err);
        r.d.go(Go::Swallow);
        r.ended(200 + 10 + 2);
    }
    if (r.start("crash")) {
        r.d.go(Go::Continue);
        r.stopped(Why::Exception);
        r.d.go(Go::Continue);
        if (r.stopped(Why::Exception)) need(r.d.stop().last, "it isn't the last chance");
        r.d.go(Go::Continue);
        r.ended(0xC0000005);
    }
    if (r.start("breaking")) {
        r.d.go(Go::Continue);
        r.stopped(Why::Code);
        r.d.go(Go::Continue);
        r.ended(9);
    }
    if (r.start("says")) {
        r.stopAt("answer");
        r.d.go(Go::Continue);
        r.stopped(Why::Breakpoint);
        bool named = false, one = false, two = false;
        for (const Thread& t : r.d.threads()) named |= t.name == "the main one";
        for (const std::string& s : r.d.log(0)) { one |= s == "Program: hello from the target"; two |= s == "Program: and wide \xC3\xA4"; }
        need(named, "the thread has no name");
        need(one, "the text is missing");
        need(two, "the wide text is missing");
        r.d.go(Go::Continue);
        r.ended(7);
    }
}

static void threads(const std::string& path) {
    g_doing = "threads";
    Run r(path);
    if (!r.start("hammer")) return;
    const auto t0 = std::chrono::steady_clock::now();
    const int id = r.stopAt("counted");
    std::map<u32, int> by;
    int stops = 0;
    for (; stops < 5000; ++stops) {
        r.d.go(stops % 7 == 3 ? Go::Into : stops % 11 == 5 ? Go::Over : Go::Continue);
        if (!need(r.idle(), "it hangs after " + std::to_string(stops) + " stops")) return;
        if (r.d.state() == State::None) break;
        const Stop s = r.d.stop();
        if (s.why == Why::Breakpoint) ++by[s.thread]; else if (!need(s.why == Why::Step, "stopped for " + std::to_string((int)s.why) + " " + s.text)) return;
    }
    r.ended(77);
    need(r.hits(id) == 2000 && by.size() == 8, std::to_string(r.hits(id)) + " hits in " + std::to_string(by.size()) + " threads");
    for (const auto& [t, n] : by) need(n == 250, std::to_string(n) + " hits in one thread");
    std::printf("  threads: 2000 hits in 8 threads, %d stops in %.2f s\n", stops, std::chrono::duration<double>(std::chrono::steady_clock::now() - t0).count());
}

static u32 beats(Run& r) { int v = 0; r.d.read(r.to("g_beats"), &v, 4); return (u32)v; }

static void attaching(const std::string& path) {
    g_doing = "attach";
    STARTUPINFOA si{};
    si.cb = sizeof si;
    PROCESS_INFORMATION p{};
    std::string line = "\"" + path + "\" beats";
    if (!need(CreateProcessA(nullptr, line.data(), nullptr, nullptr, FALSE, 0, nullptr, nullptr, &si, &p) != 0, "the target doesn't start")) return;
    Sleep(150);
    bool listed = false;
    for (const Process& x : processes()) if (x.id == p.dwProcessId) listed = x.here && path.find(x.name) != std::string::npos;
    need(listed, "the target isn't in the list");
    Run r(path);
    for (int round = 0; round < 3; ++round) {
        Launch l;
        l.process = p.dwProcessId;
        l.program.file = path.substr(path.find_last_of("\\/") + 1);
        std::string err;
        const bool on = r.d.start(l, err);
        if (!need(on, "it can't be attached: " + err) || !r.stopped(Why::Attached)) break;
        if (!round) r.learn(); else r.base = r.d.program()->base;
        need(r.d.threads().size() >= 4 && r.d.attached(), "only " + std::to_string(r.d.threads().size()) + " threads");
        const int id = r.stopAt("beat");
        for (int i = 0; i < 25; ++i) { r.d.go(i % 5 == 4 ? Go::Out : Go::Continue); if (!r.idle()) { need(false, "it doesn't stop at the breakpoint"); break; } }
        r.d.enable(id, false);
        r.d.go(Go::Continue);
        Sleep(60);
        const u32 a = beats(r);
        Sleep(60);
        need(beats(r) > a, "the program doesn't run");
        r.d.pause();
        if (!r.stopped(Why::Pause)) break;
        const u32 b = beats(r);
        Sleep(40);
        need(beats(r) == b, "it still runs while it is stopped");
        for (const Thread& t : r.d.threads()) need(!r.d.stack(t.id).empty(), "a thread without a stack");
        r.d.enable(id, true);
        if (round == 1) { r.d.go(Go::Continue); r.stopped(Why::Breakpoint); }
        if (round == 2) { r.d.go(Go::Continue); Sleep(3); }
        r.d.detach();
        need(r.idle() && r.d.state() == State::None, "it can't be detached");
        need(WaitForSingleObject(p.hProcess, 150) == WAIT_TIMEOUT, "the program ended after detaching");
        r.d.remove(id);
    }
    int left = 0;
    for (int round = 0; round < 30 && WaitForSingleObject(p.hProcess, 0) == WAIT_TIMEOUT; ++round, ++left) {
        Launch l;
        l.process = p.dwProcessId;
        l.program.file = path.substr(path.find_last_of("\\/") + 1);
        std::string err;
        const auto t0 = GetTickCount64();
        const bool on = r.d.start(l, err);
        if (!need(on, "round " + std::to_string(round) + ": " + err) || !need(r.idle(), "round " + std::to_string(round) + ": it doesn't stop, " + std::to_string(r.d.threads().size()) + " threads, " + std::to_string(r.d.modules().size()) + " modules")) { for (const std::string& s : r.d.log(r.d.logged() - 6)) std::printf("    %s\n", s.c_str()); break; }
        if (GetTickCount64() - t0 > 300) std::printf("    round %d: attaching took %llu ms\n", round, GetTickCount64() - t0);
        const int id = r.stopAt("beat");
        for (int i = 0; i < round % 4; ++i) { r.d.go(Go::Continue); r.idle(); }
        if (round % 5) { r.d.go(Go::Continue); if (round % 3) Sleep(1 + round % 4); }
        r.d.detach();
        r.idle();
        r.d.remove(id);
    }
    need(left == 30, "only " + std::to_string(left) + " times in a row");
    long quit = 1;
    SIZE_T n = 0;
    WriteProcessMemory(p.hProcess, (void*)(uintptr_t)r.to("g_quit"), &quit, 4, &n);
    DWORD code = 0;
    need(WaitForSingleObject(p.hProcess, 5000) == WAIT_OBJECT_0 && GetExitCodeProcess(p.hProcess, &code) && code == 55, "the program ended with " + std::to_string((int)code));
    TerminateProcess(p.hProcess, 2);
    CloseHandle(p.hThread);
    CloseHandle(p.hProcess);

    g_doing = "pause";
    if (!r.start("beats", StopAt::Nowhere)) return;
    Sleep(200);
    for (int i = 0; i < 30; ++i) {
        r.d.pause();
        if (!r.stopped(Why::Pause)) return;
        r.base = r.d.program() ? r.d.program()->base : 0;
        if (i % 3 == 1) { for (const Thread& t : r.d.threads()) if (!t.main) { r.d.go(Go::Over, t.id); break; } r.idle(200); if (r.d.state() == State::Running) { r.d.pause(); r.idle(); } }
        if (r.d.state() == State::Stopped) r.d.go(Go::Continue);
    }
    r.d.kill();
    need(r.idle() && r.d.state() == State::None, "it can't be ended while it runs");
}

int main(int argc, char** argv) {
    setvbuf(stdout, nullptr, _IONBF, 0);
    const std::string only = argc > 2 && std::strlen(argv[argc - 1]) == 1 ? argv[--argc] : "";
    for (int i = 1; i < argc; ++i) {
        std::printf("%s\n", argv[i]);
        const auto run = [&](const char* key, void (*what)(const std::string&)) { if (only.empty() || only == key) what(argv[i]); };
        run("1", starting);
        run("2", breakpoints);
        run("3", stepping);
        run("4", watching);
        run("5", exceptions);
        run("6", threads);
        run("7", attaching);
    }
    std::printf("debugger check: %d checks, %d problems\n", g_done, g_bad);
    return g_bad != 0;
}
