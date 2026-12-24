#include "debugger/Core.h"
#include <algorithm>
#include <array>
#include <cerrno>
#include <chrono>
#include <climits>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <deque>
#include <dirent.h>
#include <fcntl.h>
#include <poll.h>
#include <sched.h>
#include <sys/eventfd.h>
#include <sys/ioctl.h>
#include <sys/ptrace.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <termios.h>
#include <unistd.h>

extern char** environ;

namespace velocity_dism::debugger {

namespace {

using Clock = std::chrono::steady_clock;
using std::chrono::microseconds;
using std::chrono::milliseconds;

constexpr long kOptions = PTRACE_O_TRACECLONE | PTRACE_O_TRACEFORK | PTRACE_O_TRACEVFORK | PTRACE_O_TRACEVFORKDONE | PTRACE_O_TRACEEXEC;
constexpr int  kEventStop = 128;

std::string slurp(const std::string& path, size_t most = 64u << 20) {
    std::string s;
    const int fd = open(path.c_str(), O_RDONLY | O_CLOEXEC);
    if (fd < 0) return s;
    char b[16384];
    for (ssize_t n; s.size() < most && (n = ::read(fd, b, sizeof b)) > 0;) s.append(b, (size_t)n);
    close(fd);
    return s;
}

std::string linkOf(const std::string& path) {
    std::string s(PATH_MAX, '\0');
    const ssize_t n = readlink(path.c_str(), s.data(), s.size());
    s.resize(n > 0 ? (size_t)n : 0);
    return s;
}

std::string line(std::string s) { return s.substr(0, s.find('\n')); }

std::string proc(u32 id) { return "/proc/" + std::to_string(id); }

std::string field(const std::string& status, const char* name) {
    const std::string key = std::string("\n") + name + ":";
    const size_t at = status.find(key);
    if (at == std::string::npos) return {};
    const size_t from = status.find_first_not_of(" \t", at + key.size());
    return from == std::string::npos ? std::string() : status.substr(from, status.find('\n', from) - from);
}

std::string undeleted(std::string path) {
    static const std::string kGone = " (deleted)";
    if (path.size() > kGone.size() && path.compare(path.size() - kGone.size(), kGone.size(), kGone) == 0) path.resize(path.size() - kGone.size());
    return path;
}

std::string narrow(const std::wstring& w) {
    std::string s;
    for (const wchar_t c : w) s += (char)c;
    return s;
}

std::vector<std::string> split(const std::string& s) {
    std::vector<std::string> out;
    std::string word;
    bool any = false;
    char quote = 0;
    for (size_t i = 0; i < s.size(); ++i) {
        const char c = s[i];
        if (quote == '\'' ? c == '\'' : quote && c == quote) quote = 0;
        else if (!quote && (c == '"' || c == '\'')) { quote = c; any = true; }
        else if (c == '\\' && quote != '\'' && i + 1 < s.size() && (!quote || s[i + 1] == '"' || s[i + 1] == '\\')) { word += s[++i]; any = true; }
        else if (!quote && (c == ' ' || c == '\t' || c == '\n')) { if (any) out.push_back(std::move(word)); word.clear(); any = false; }
        else { word += c; any = true; }
    }
    if (any) out.push_back(std::move(word));
    return out;
}

const char* shortName(int sig) {
    switch (sig) {
        case SIGHUP: return "SIGHUP";       case SIGINT: return "SIGINT";       case SIGQUIT: return "SIGQUIT";   case SIGILL: return "SIGILL";
        case SIGTRAP: return "SIGTRAP";     case SIGABRT: return "SIGABRT";     case SIGBUS: return "SIGBUS";     case SIGFPE: return "SIGFPE";
        case SIGKILL: return "SIGKILL";     case SIGUSR1: return "SIGUSR1";     case SIGSEGV: return "SIGSEGV";   case SIGUSR2: return "SIGUSR2";
        case SIGPIPE: return "SIGPIPE";     case SIGALRM: return "SIGALRM";     case SIGTERM: return "SIGTERM";   case SIGSTKFLT: return "SIGSTKFLT";
        case SIGCHLD: return "SIGCHLD";     case SIGCONT: return "SIGCONT";     case SIGSTOP: return "SIGSTOP";   case SIGTSTP: return "SIGTSTP";
        case SIGTTIN: return "SIGTTIN";     case SIGTTOU: return "SIGTTOU";     case SIGURG: return "SIGURG";     case SIGXCPU: return "SIGXCPU";
        case SIGXFSZ: return "SIGXFSZ";     case SIGVTALRM: return "SIGVTALRM"; case SIGPROF: return "SIGPROF";   case SIGWINCH: return "SIGWINCH";
        case SIGIO: return "SIGIO";         case SIGPWR: return "SIGPWR";       case SIGSYS: return "SIGSYS";     default: return nullptr;
    }
}

std::string signalName(int sig) { const char* s = shortName(sig); return s ? s : "signal " + std::to_string(sig); }

std::string signalText(int sig, const siginfo_t& i) {
    const bool own = i.si_code > 0 && i.si_code != SI_KERNEL;
    std::string what;
    switch (sig) {
        case SIGSEGV: what = "Segmentation fault"; break;
        case SIGBUS:  what = own && i.si_code == BUS_ADRALN ? "Misaligned address" : "Bus error"; break;
        case SIGILL:  what = "Illegal instruction"; break;
        case SIGABRT: what = "Aborted"; break;
        case SIGSYS:  what = "Forbidden system call"; break;
        case SIGTERM: what = "Asked to end"; break;
        case SIGINT:  what = "Interrupted"; break;
        case SIGPIPE: what = "Broken pipe"; break;
        case SIGTRAP: what = "Trap"; break;
        case SIGFPE:
            what = !own ? "Arithmetic error" : i.si_code == FPE_INTDIV ? "Integer division by zero" : i.si_code == FPE_INTOVF ? "Integer overflow" : i.si_code == FPE_FLTDIV ? "Float division by zero" :
                   i.si_code == FPE_FLTOVF ? "Float overflow" : i.si_code == FPE_FLTUND ? "Float underflow" : i.si_code == FPE_FLTRES ? "Float inexact result" : "Float invalid operation";
            break;
        default: what = "Signal"; break;
    }
    what += " (" + signalName(sig) + ")";
    if (own && (sig == SIGSEGV || sig == SIGBUS)) what += (i.si_code == SEGV_ACCERR && sig == SIGSEGV ? " without permission for " : " using ") + hex((u64)(uintptr_t)i.si_addr);
    return what;
}

bool harmless(int sig) { return sig == SIGCHLD || sig == SIGURG || sig == SIGWINCH || sig == SIGCONT || sig == SIGSTOP || sig == SIGTSTP || sig == SIGTTIN || sig == SIGTTOU; }

std::string refusal(u32 id, int error) {
    const std::string status = slurp(proc(id) + "/status");
    if (error == ESRCH || status.empty()) return "This program isn't running anymore";
    if (const std::string by = field(status, "TracerPid"); !by.empty() && by != "0") {
        const std::string whole = field(slurp("/proc/" + by + "/status"), "Tgid"), pid = whole.empty() ? by : whole, who = line(slurp("/proc/" + pid + "/comm"));
        return (who.empty() ? "Another program" : who) + " (" + pid + ") is already attached to it, and Linux only allows one debugger per program";
    }
    if (error != EPERM) return std::strerror(error);
    if (geteuid() && std::strtoul(field(status, "Uid").c_str(), nullptr, 10) != geteuid()) return "It belongs to another user. Start Velocity Dism with sudo for that";
    const int scope = std::atoi(slurp("/proc/sys/kernel/yama/ptrace_scope").c_str());
    if (scope == 1 && geteuid()) return "Linux only allows it for programs that were started here. To allow it until the next restart, run: sudo sysctl kernel.yama.ptrace_scope=0";
    if (scope == 2 && geteuid()) return "Linux only allows it for root here. Start Velocity Dism with sudo, or run: sudo sysctl kernel.yama.ptrace_scope=0";
    if (scope == 3) return "Debugging is turned off on this system (kernel.yama.ptrace_scope is 3)";
    return "Linux doesn't allow it, the program is protected";
}

template <class T> void* raw(T v) {
    if constexpr (std::is_pointer_v<T>) return (void*)v;
    else return (void*)(uintptr_t)v;
}
template <class A = int, class D = int> long trace(__ptrace_request what, u32 id, A at = 0, D data = 0) { return ptrace(what, (pid_t)id, raw(at), raw(data)); }

size_t offsetOfDebug(int i) { return offsetof(struct user, u_debugreg) + (size_t)i * sizeof(long); }

}

bool canDebug(bool) { return true; }

std::vector<Process> processes() {
    std::vector<Process> out;
    DIR* const all = opendir("/proc");
    if (!all) return out;
    while (const dirent* e = readdir(all)) {
        char* end = nullptr;
        const unsigned long id = std::strtoul(e->d_name, &end, 10);
        if (!id || *end || id == (unsigned long)getpid()) continue;
        Process p;
        p.id = (u32)id;
        p.path = undeleted(linkOf(proc(p.id) + "/exe"));
        if (p.path.empty() && slurp(proc(p.id) + "/cmdline", 1).empty()) continue;
        p.name = p.path.empty() ? line(slurp(proc(p.id) + "/comm")) : fileOf(p.path);
        u8 head[5] = {};
        const int fd = open((proc(p.id) + "/exe").c_str(), O_RDONLY | O_CLOEXEC);
        p.here = fd >= 0 && ::read(fd, head, sizeof head) == sizeof head;
        if (fd >= 0) close(fd);
        p.x64 = head[4] != 1;
        out.push_back(std::move(p));
    }
    closedir(all);
    std::sort(out.begin(), out.end(), [](const Process& a, const Process& b) { const std::string x = lower(a.name), y = lower(b.name); return x != y ? x < y : a.id < b.id; });
    return out;
}

namespace {

using Lock = Debugger::Impl::Lock;

struct Linux : Debugger::Impl {
    struct Region { u64 from = 0, to = 0, offset = 0, inode = 0; bool runs = false; std::string path; };

    int  memory = -1, bell = -1, terminal = -1;
    bool launched = false, over = false, hung = false, stale = false;
    u32  alone = 0;
    Clock::time_point aloneSince, moved, typed;
    std::deque<u32>    queue;
    std::set<u32>      sharing;
    std::map<u32, int> strangers;
    std::array<u64, 5> armed{};
    std::vector<const Work*> jobs;
    std::condition_variable  served;
    std::thread::id    self;
    std::string        maps, partial, farewell;
    std::map<std::pair<u64, std::string>, Module> seen;
    mutable std::map<u64, elf::Entries> unwinds;
    int  escape = 0;
    u64  entry = 0, loader = 0;

    Linux() : bell(eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC)) {}
    ~Linux() override { if (bell >= 0) close(bell); }

    void nudge() override {
        const u64 one = 1;
        [[maybe_unused]] const ssize_t n = ::write(bell, &one, sizeof one);
    }

    void onWorker(Lock& lock, const Work& work) override {
        if (state == State::None || std::this_thread::get_id() == self) { work(); return; }
        bool done = false;
        const Work job = [&] { work(); done = true; };
        jobs.push_back(&job);
        nudge();
        served.wait(lock, [&] { return done; });
    }

    void serve() {
        if (jobs.empty()) return;
        while (!jobs.empty()) {
            const Work* const job = jobs.front();
            jobs.erase(jobs.begin());
            (*job)();
        }
        served.notify_all();
    }

    void openMemory() {
        if (memory >= 0) close(memory);
        memory = open((proc(pid) + "/mem").c_str(), O_RDWR | O_CLOEXEC);
    }

    u32 anyone(bool stopped) const {
        const auto main = tasks.find(pid);
        if (main != tasks.end() && !main->second.gone && (!stopped || main->second.stopped)) return pid;
        for (const auto& [id, t] : tasks) if (!t.gone && (!stopped || t.stopped)) return id;
        return 0;
    }

    static size_t peek(u32 id, u64 at, u8* out, size_t n) {
        size_t done = 0;
        while (done < n) {
            const u64 base = (at + done) & ~7ull, skip = at + done - base;
            const size_t part = (size_t)std::min<u64>(8 - skip, n - done);
            errno = 0;
            const long word = trace(PTRACE_PEEKDATA, id, base, 0);
            if (errno) break;
            std::memcpy(out + done, (const u8*)&word + skip, part);
            done += part;
        }
        return done;
    }

    static size_t pokeAs(u32 id, u64 at, const u8* from, size_t n) {
        size_t done = 0;
        while (done < n) {
            const u64 base = (at + done) & ~7ull, skip = at + done - base;
            const size_t part = (size_t)std::min<u64>(8 - skip, n - done);
            errno = 0;
            long word = trace(PTRACE_PEEKDATA, id, base, 0);
            if (errno) break;
            std::memcpy((u8*)&word + skip, from + done, part);
            if (trace(PTRACE_POKEDATA, id, base, word)) break;
            done += part;
        }
        return done;
    }

    size_t rawRead(u64 at, void* out, size_t n) const override {
        size_t done = 0;
        while (memory >= 0 && done < n && at + done < 1ull << 63) {
            const ssize_t got = pread(memory, (u8*)out + done, n - done, (off_t)(at + done));
            if (got <= 0) break;
            done += (size_t)got;
        }
        const u32 id = memory < 0 ? anyone(false) : 0;
        while (id && done < n && at + done < 1ull << 63) {
            const u64 here = at + done;
            const iovec mine{(u8*)out + done, std::min<size_t>(n - done, 1u << 20)}, theirs{(void*)here, mine.iov_len};
            ssize_t got = process_vm_readv((pid_t)id, &mine, 1, &theirs, 1, 0);
            if (got <= 0)
                if (const u32 held = std::this_thread::get_id() == self ? anyone(true) : 0) got = (ssize_t)peek(held, here, (u8*)out + done, std::min<size_t>(n - done, 4096 - (here & 4095)));
            if (got <= 0) break;
            done += (size_t)got;
        }
        return done;
    }

    bool rawWrite(u64 at, const void* from, size_t n) override {
        if (at >= 1ull << 63) { errno = EIO; return false; }
        size_t done = 0;
        const u32 id = memory < 0 ? anyone(false) : 0;
        while (done < n) {
            const iovec mine{(u8*)from + done, n - done}, theirs{(void*)(at + done), n - done};
            const ssize_t put = memory >= 0 ? pwrite(memory, (const u8*)from + done, n - done, (off_t)(at + done)) : id ? process_vm_writev((pid_t)id, &mine, 1, &theirs, 1, 0) : -1;
            if (put <= 0) break;
            done += (size_t)put;
        }
        return done == n || poke(at + done, (const u8*)from + done, n - done);
    }

    bool poke(u64 at, const u8* from, size_t n) {
        quiet();
        const u32 id = anyone(true);
        if (!id) { errno = ESRCH; return false; }
        return pokeAs(id, at, from, n) == n;
    }

    void plant(u64 at, bool out) {
        const auto p = planted.find(at);
        if (p == planted.end()) return;
        const u8 stopByte = 0xCC;
        const u8* const from = out ? &p->second : &stopByte;
        if (memory >= 0) { [[maybe_unused]] const ssize_t n = pwrite(memory, from, 1, (off_t)at); return; }
        if (const u32 id = anyone(true); id && pokeAs(id, at, from, 1) == 1) return;
        if (out) return;
        planted.erase(p);
        stale = true;
    }

    std::string lastError() const override { return std::strerror(errno); }

    bool lifted(u64 at) const override {
        return !sharing.empty() || std::any_of(tasks.begin(), tasks.end(), [&](const auto& t) { return t.second.lifted == at; });
    }

    bool load(u32 id, Task& t) {
        if (t.loaded) return true;
        if (!t.stopped) return false;
        t.loaded = !trace(PTRACE_GETREGS, id, 0, &t.regs);
        t.changed = false;
        return t.loaded;
    }
    void flush(u32 id, Task& t) {
        if (t.loaded && t.changed) trace(PTRACE_SETREGS, id, 0, &t.regs);
        t.loaded = t.changed = false;
    }
    void moveIp(u32 id, Task& t, u64 to) {
        if (!load(id, t) || t.regs.rip == to) return;
        t.regs.rip = to;
        t.regs.orig_rax = ~0ull;
        t.changed = true;
    }

    Spot spot(u32 id) override {
        const auto t = tasks.find(id);
        return t != tasks.end() && load(id, t->second) ? Spot{t->second.regs.rip, t->second.regs.rsp} : Spot{};
    }

    void beginStep(u32, Task& t) override { t.step = true; t.stray = false; }
    void cancelStep(u32, Task& t) override { t.step = t.lifted != 0; t.stray = t.stepping; }

    void passOver(u32 id) override {
        const auto t = tasks.find(id);
        if (t == tasks.end() || !load(id, t->second)) return;
        t->second.regs.eflags |= kResume;
        t->second.changed = true;
    }

    bool waits(u32 id) override {
        const auto t = tasks.find(id);
        if (t == tasks.end() || !load(id, t->second)) return false;
        const i64 call = x64 ? (i64)t->second.regs.orig_rax : (i32)t->second.regs.orig_rax, result = x64 ? (i64)t->second.regs.rax : (i32)t->second.regs.rax;
        return call >= 0 && result <= -512 && result >= -516;
    }

    bool armThread(u32 id, Task& t) {
        t.armed = true;
        const auto put = [&](int i, u64 v) { return !trace(PTRACE_POKEUSER, id, offsetOfDebug(i), v); };
        put(7, 0);
        for (int i = 0; i < 4; ++i) put(i, armed[(size_t)i]);
        put(6, 0);
        return !armed[4] || put(7, armed[4]);
    }

    void arm(const std::vector<Breakpoint*>& all) override {
        std::array<u64, 5> want{};
        for (size_t i = 0; i < all.size() && i < 4; ++i) {
            const u64 kind = all[i]->kind == Kind::Execute ? 0 : all[i]->kind == Kind::Write ? 1 : 3;
            const u64 size = all[i]->kind == Kind::Execute || all[i]->size == 1 ? 0 : all[i]->size == 2 ? 1 : all[i]->size == 4 ? 3 : 2;
            want[i] = all[i]->address;
            want[4] |= 1ull << (i * 2) | (kind | size << 2) << (16 + i * 4);
        }
        if (want == armed) return;
        quiet();
        armed = want;
        bool ok = true;
        for (auto& [id, t] : tasks) { t.armed = false; if (t.stopped) ok &= armThread(id, t); }
        for (Breakpoint* b : all) b->problem = ok ? "" : "The processor doesn't take this address";
    }

    std::string living() const {
        const auto t = tasks.find(pid);
        if (t != tasks.end() && !t->second.gone) return proc(pid);
        for (const auto& [id, x] : tasks) if (!x.gone) return proc(id);
        return proc(pid);
    }

    bool isThread(u32 id) const { return !access((proc(pid) + "/task/" + std::to_string(id)).c_str(), F_OK); }

    void bare(bool out) {
        std::vector<u64> all;
        for (const auto& [at, byte] : planted)
            if (std::none_of(tasks.begin(), tasks.end(), [&, at = at](const auto& t) { return t.second.lifted == at; })) all.push_back(at);
        for (const u64 at : all) plant(at, out);
    }

    void letGo(u32 child, bool copy) {
        int status = 0;
        if (!strangers.erase(child))
            while (waitpid((pid_t)child, &status, __WALL) < 0) if (errno != EINTR) return;
        if (WIFSTOPPED(status) || !status) {
            const int fd = copy ? open((proc(child) + "/mem").c_str(), O_RDWR | O_CLOEXEC) : -1;
            for (const auto& [at, byte] : planted)
                if (copy && !lifted(at) && (fd < 0 || pwrite(fd, &byte, 1, (off_t)at) != 1)) pokeAs(child, at, &byte, 1);
            if (fd >= 0) close(fd);
            trace(PTRACE_DETACH, child, 0, 0);
        }
    }

    void replaced(u32 id) {
        planted.clear();
        removed.clear();
        temps.clear();
        sharing.clear();
        queue.clear();
        seen.clear();
        maps.clear();
        alone = 0;
        hook = 0;
        for (Breakpoint& b : points) b.address = 0;
        std::erase_if(tasks, [&](const auto& t) { return t.first != id; });
        Task& t = tasks[id];
        t = {};
        t.stopped = true;
        armed = {};
        t.armed = true;
        openMemory();
    }

    void drop(u32 id) {
        const auto t = tasks.find(id);
        if (t == tasks.end()) return;
        const u64 at = t->second.lifted;
        tasks.erase(t);
        if (sharing.erase(id) && sharing.empty() && !over) bare(false);
        if (at && planted.count(at) && !lifted(at) && !over) plant(at, false);
        if (alone == id) alone = 0;
        std::erase(queue, id);
        stale |= std::erase_if(temps, [&](const Temp& x) { return x.thread == id; }) != 0;
        ++changes;
    }

    static bool trapQueued(u32 id) {
        __ptrace_peeksiginfo_args what{0, 0, 16};
        siginfo_t all[16];
        const long n = trace(PTRACE_PEEKSIGINFO, id, &what, all);
        return n > 0 && std::any_of(all, all + n, [](const siginfo_t& i) { return i.si_signo == SIGTRAP && i.si_code > 0; });
    }

    void arrive(u32 id, int status) {
        if (WIFEXITED(status) || WIFSIGNALED(status)) {
            strangers.erase(id);
            if (id == pid) {
                over = true;
                exit = WIFEXITED(status) ? (u32)WEXITSTATUS(status) : 128u + (u32)WTERMSIG(status);
                farewell = WIFEXITED(status) ? "The program ended with code " + std::to_string(*exit) + " (0x" + hex(*exit) + ")" : "The program was ended by " + signalName(WTERMSIG(status));
            }
            drop(id);
            return;
        }
        if (!WIFSTOPPED(status)) return;
        const int sig = WSTOPSIG(status), event = status >> 16;
        if (event == PTRACE_EVENT_EXEC) replaced(id);
        else if (!tasks.count(id)) {
            if (!isThread(id)) { strangers[id] = status; return; }
            tasks[id];
            ++changes;
        }
        Task& t = tasks[id];
        t.stopped = true;
        t.stuck = t.group = t.deliver = t.hit = t.loaded = t.changed = false;
        if (!t.armed) { if (armed[4]) armThread(id, t); else t.armed = true; }
        if (event == kEventStop) {
            if (trapQueued(id)) { t.stopped = false; trace(PTRACE_CONT, id); return; }
            t.group = sig != SIGTRAP;
            return;
        }
        if (event == PTRACE_EVENT_CLONE || event == PTRACE_EVENT_FORK || event == PTRACE_EVENT_VFORK) {
            unsigned long child = 0;
            trace(PTRACE_GETEVENTMSG, id, 0, &child);
            if (event == PTRACE_EVENT_CLONE && isThread((u32)child)) { tasks[(u32)child]; ++changes; return; }
            if (event == PTRACE_EVENT_VFORK) {
                if (sharing.empty()) bare(true);
                sharing.insert(id);
                if (!alone) { alone = id; aloneSince = Clock::now(); }
            }
            letGo((u32)child, event == PTRACE_EVENT_FORK);
            return;
        }
        if (event == PTRACE_EVENT_VFORK_DONE) {
            if (sharing.erase(id) && sharing.empty()) bare(false);
            if (alone == id && !t.lifted) alone = 0;
            return;
        }
        if (event && event != PTRACE_EVENT_EXEC) return;
        t.status = status;
        t.deliver = !event;
        queue.push_back(id);
        siginfo_t i{};
        if (event || sig != SIGTRAP || trace(PTRACE_GETSIGINFO, id, 0, &i) || i.si_code != SI_KERNEL || !load(id, t)) return;
        const u64 at = t.regs.rip - 1;
        if (!planted.count(at) || t.lifted == at) return;
        moveIp(id, t, at);
        t.hit = true;
    }

    bool collect() {
        bool any = false;
        int status = 0;
        while (!over) {
            const pid_t id = waitpid(-1, &status, __WALL | __WNOTHREAD | WNOHANG);
            if (id < 0 && errno == ECHILD) over = true;
            if (id <= 0) break;
            arrive((u32)id, status);
            any = true;
        }
        return any;
    }

    void quiet() override {
        if (!live) return;
        std::vector<u32> waiting;
        for (const auto& [id, t] : tasks)
            if (!t.stopped && !t.gone && !t.stuck && !sharing.count(id) && !trace(PTRACE_INTERRUPT, id, 0, 0)) waiting.push_back(id);
        const auto since = Clock::now();
        while (!waiting.empty() && !over) {
            bool any = false;
            for (size_t i = 0; i < waiting.size() && !over;) {
                const u32 id = waiting[i];
                int status = 0;
                const pid_t got = waitpid((pid_t)id, &status, __WALL | WNOHANG);
                if (!got) { ++i; continue; }
                any = true;
                if (got > 0) arrive(id, status); else drop(id);
                if (const auto t = tasks.find(id); t != tasks.end() && !t->second.stopped) { ++i; continue; }
                waiting.erase(waiting.begin() + (ptrdiff_t)i);
            }
            std::erase_if(waiting, [&](u32 id) { return !tasks.count(id); });
            if (any || waiting.empty()) continue;
            const auto took = Clock::now() - since;
            if (took < microseconds(300)) { sched_yield(); continue; }
            usleep(took < milliseconds(5) ? 50 : 1000);
            if (took < milliseconds(30)) continue;
            std::erase_if(waiting, [&](u32 id) {
                const std::string stat = slurp(proc(pid) + "/task/" + std::to_string(id) + "/stat", 1);
                const size_t name = stat.rfind(") ");
                const char now = name == std::string::npos ? 'X' : stat[name + 2];
                Task& t = tasks[id];
                t.gone = now == 'Z' || now == 'X';
                t.stuck = !t.gone && (now == 'D' || took > milliseconds(500));
                return t.gone || t.stuck;
            });
        }
    }

    void resume(u32 id, Task& t) {
        flush(id, t);
        t.stopped = false;
        if (std::exchange(t.group, false)) { trace(PTRACE_LISTEN, id, 0, 0); return; }
        int sig = std::exchange(t.signal, 0);
        if (!t.step && !t.later.empty()) {
            if (!sig && t.deliver && !trace(PTRACE_SETSIGINFO, id, 0, &t.later.front())) {
                sig = t.later.front().si_signo;
                t.later.erase(t.later.begin());
            }
            for (const siginfo_t& i : t.later) syscall(SYS_tgkill, pid, id, i.si_signo);
            t.later.clear();
        }
        t.deliver = false;
        trace(t.step ? PTRACE_SINGLESTEP : PTRACE_CONT, id, 0, sig);
        moved = Clock::now();
    }

    void lift(u32 id, Task& t, u64 at) {
        quiet();
        if (over || !tasks.count(id) || !planted.count(at)) return;
        if (!lifted(at)) rawWrite(at, &planted[at], 1);
        t.lifted = at;
        t.step = true;
        disasm::Instruction insn;
        if (!instructionAt(at, insn)) return;
        t.pushed = pushesFlags(insn);
        if (!leavesProgram(insn)) { alone = id; aloneSince = Clock::now(); }
    }

    void land(u32 id, Task& t) {
        const u64 at = std::exchange(t.lifted, 0);
        const u8 stopByte = 0xCC;
        if (planted.count(at) && !lifted(at)) { quiet(); rawWrite(at, &stopByte, 1); }
        if (alone == id) alone = 0;
    }

    void resumeAll() {
        for (auto& [id, t] : tasks) {
            if (alone || over) break;
            if (!t.skip || !t.stopped || t.status || t.group) continue;
            const u64 at = std::exchange(t.skip, 0);
            if (sharing.empty() && load(id, t) && t.regs.rip == at && planted.count(at)) lift(id, t, at);
        }
        for (auto& [id, t] : tasks) if (t.stopped && !t.status && (!alone || alone == id)) resume(id, t);
    }

    u32 next() {
        for (auto it = queue.begin(); it != queue.end();) {
            const auto t = tasks.find(*it);
            if (t == tasks.end() || !t->second.status) { it = queue.erase(it); continue; }
            if (alone && *it != alone) { ++it; continue; }
            const u32 id = *it;
            queue.erase(it);
            return id;
        }
        return 0;
    }

    void say() {
        if (!partial.empty()) note("Program: " + partial);
        partial.clear();
    }

    void hear(const char* s, size_t n) {
        for (size_t i = 0; i < n; ++i) {
            const char c = s[i];
            if (escape) {
                if (escape == 1) escape = c == '[' ? 2 : c == ']' ? 3 : 0;
                else if (escape == 2 ? c >= 0x40 && c <= 0x7E : c == 7 || c == 0x1B) escape = 0;
                continue;
            }
            if (c == 0x1B) escape = 1;
            else if (c == '\n') { note("Program: " + partial); partial.clear(); }
            else if (c == '\r') { if (i + 1 < n && s[i + 1] != '\n') partial.clear(); }
            else if (c == '\b') { if (!partial.empty()) partial.pop_back(); }
            else if (c == '\t') partial += "    ";
            else if ((u8)c >= 0x20) partial += c;
            if (partial.size() >= 4096) say();
        }
    }

    void drain() {
        if (terminal < 0) return;
        char b[16384];
        ssize_t n = 0;
        for (int i = 0; i < 16 && (n = ::read(terminal, b, sizeof b)) > 0; ++i) { hear(b, (size_t)n); typed = Clock::now(); hung = false; }
        if (n < 0 && errno == EIO) hung = true;
        if (!partial.empty() && Clock::now() - typed > milliseconds(60)) say();
    }

    void nap(Lock& lock, bool still) {
        const auto quietFor = std::chrono::duration_cast<std::chrono::nanoseconds>(Clock::now() - moved);
        lock.unlock();
        if (!still && quietFor < microseconds(200)) { sched_yield(); lock.lock(); return; }
        const i64 most = still ? 20000000 : 10000000, ns = still ? most : std::clamp<i64>(quietFor.count() / 8, 50000, most);
        const timespec wait{0, (long)ns};
        pollfd p[2] = {{bell, POLLIN, 0}, {terminal, POLLIN, 0}};
        ppoll(p, terminal >= 0 && !hung ? 2 : 1, &wait, nullptr);
        lock.lock();
        u64 rung = 0;
        if (p[0].revents) [[maybe_unused]] const ssize_t n = ::read(bell, &rung, sizeof rung);
        drain();
    }

    void idle(Lock& lock) override {
        while (!over) {
            serve();
            if (busy() || over) break;
            collect();
            if (!over) nap(lock, true);
        }
    }

    void finish() override { if (!over && live) ::kill((pid_t)pid, SIGKILL); }

    std::vector<Region> regions(const std::string& text) const {
        std::vector<Region> out;
        for (size_t at = 0; at < text.size();) {
            const size_t end = std::min(text.find('\n', at), text.size());
            const std::string s = text.substr(at, end - at);
            at = end + 1;
            Region r;
            unsigned long long from = 0, to = 0, offset = 0, inode = 0;
            char rights[8] = {};
            int path = 0;
            if (std::sscanf(s.c_str(), "%llx-%llx %7s %llx %*x:%*x %llu %n", &from, &to, rights, &offset, &inode, &path) < 5) continue;
            r.from = from;
            r.to = to;
            r.offset = offset;
            r.inode = inode;
            r.runs = rights[2] == 'x';
            if (path && (size_t)path < s.size()) r.path = s.substr((size_t)path);
            out.push_back(std::move(r));
        }
        return out;
    }

    void refresh() override {
        if (!live || over) return;
        std::string text = slurp(living() + "/maps");
        if (text.empty() || text == maps) return;
        maps = std::move(text);
        const std::vector<Region> all = regions(maps);
        std::vector<Module> now;
        for (const Region& r : all) {
            const bool shared = r.path == "[vdso]";
            if (!shared && (r.offset || !r.inode)) continue;
            const auto known = seen.find({r.from, r.path});
            elf::Headers h;
            const auto runs = [&](u64 at) { return std::any_of(all.begin(), all.end(), [&](const Region& x) { return x.runs && x.inode == r.inode && x.path == r.path && at >= x.from && at < x.to; }); };
            if (known != seen.end()) { now.push_back(known->second); continue; }
            if (!elf::readHeaders(reader(), r.from, h)) continue;
            bool whole = true;
            for (const auto& p : h.parts) if (p.type == 1 && p.flags & 1 && p.size) whole &= runs(h.x64 ? h.bias + p.at : (u64)(u32)(h.bias + p.at));
            if (!whole) continue;
            Module m;
            m.base = h.base;
            m.size = h.size;
            m.entry = h.program || h.entry == entry ? h.entry : 0;
            m.path = shared ? "" : undeleted(r.path);
            m.name = shared ? "[vdso]" : fileOf(m.path);
            m.x64 = h.x64;
            seen[{r.from, r.path}] = m;
            now.push_back(std::move(m));
        }
        const std::string program = entry ? "" : undeleted(linkOf(living() + "/exe"));
        std::stable_partition(now.begin(), now.end(), [&](const Module& m) { return entry ? entry >= m.base && entry - m.base < m.size : !program.empty() && m.path == program; });
        const auto same = [](const Module& a, const Module& b) { return a.base == b.base && a.size == b.size && a.path == b.path; };
        const auto within = [&](const std::vector<Module>& in, const Module& m) { return std::any_of(in.begin(), in.end(), [&](const Module& x) { return same(x, m); }); };
        bool changed = false;
        for (const Module& m : modules) {
            if (within(now, m)) continue;
            note("Unloaded " + m.name);
            for (auto it = planted.lower_bound(m.base); it != planted.end() && it->first < m.base + m.size;) it = planted.erase(it);
            exports.erase(m.base);
            unwinds.erase(m.base);
            std::erase_if(seen, [&](const auto& x) { return same(x.second, m); });
            changed = true;
        }
        for (const Module& m : now) {
            if (within(modules, m)) continue;
            note("Loaded " + (m.path.empty() ? m.name : m.path) + " at " + hex(m.base));
            exports.erase(m.base);
            changed = true;
        }
        if (!changed) return;
        modules = std::move(now);
        pickProgram();
    }

    bool same(const Module& m) const override {
        elf::Headers h;
        return elf::readHeaders(reader(), m.base, h) && h.stamp == identity.stamp && h.size == identity.size;
    }

    Names namesOf(const Module& m) const override {
        elf::Headers h;
        if (!elf::readHeaders(reader(), m.base, h)) return {};
        Names out;
        withFile(m, [&](const Reader& file) { out = elf::readSymbols(file, h); });
        return out.empty() ? elf::readDynamic(reader(), h) : out;
    }

    template <class F> void withFile(const Module& m, F&& f) const {
        const int fd = m.path.empty() ? -1 : open((living() + "/root" + m.path).c_str(), O_RDONLY | O_CLOEXEC | O_NONBLOCK);
        if (fd < 0) return;
        const Reader file = [fd](u64 at, void* to, size_t n) {
            size_t done = 0;
            for (ssize_t got; done < n && (got = pread(fd, (u8*)to + done, n - done, (off_t)(at + done))) > 0;) done += (size_t)got;
            return done;
        };
        u8 a[32] = {}, b[32] = {};
        if (file(0, a, sizeof a) == sizeof a && read(m.base, b, sizeof b) == sizeof b && !std::memcmp(a, b, sizeof a)) f(file);
        close(fd);
    }

    const elf::Entries& unwindsOf(const Module& m) const {
        const auto [it, fresh] = unwinds.try_emplace(m.base);
        elf::Headers h;
        if (fresh && elf::readHeaders(reader(), m.base, h)) withFile(m, [&](const Reader& file) { it->second = elf::readUnwinds(file, reader(), h); });
        return it->second;
    }

    template <class F> auto placed(F&& f) const {
        const Reader read = reader();
        return f(elf::Place{read, modules, [this](const Module& m) -> const elf::Entries& { return unwindsOf(m); }});
    }
    std::vector<Frame>   frames(const Registers& now, size_t most) const override { return placed([&](const elf::Place& in) { return elf::walk(in, now, most); }); }
    std::optional<Frame> caller(const Registers& now) const override { return placed([&](const elf::Place& in) { return elf::callerOf(in, now); }); }

    std::optional<Registers> registersOf(u32 id) override {
        const auto t = tasks.find(id);
        if (t == tasks.end() || !load(id, t->second)) return std::nullopt;
        const user_regs_struct& u = t->second.regs;
        Registers r;
        r.x64 = x64;
        r.ip = u.rip;
        r.flags = (u32)u.eflags & ~kResume;
        const u64 g[16] = {u.rax, u.rcx, u.rdx, u.rbx, u.rsp, u.rbp, u.rsi, u.rdi, u.r8, u.r9, u.r10, u.r11, u.r12, u.r13, u.r14, u.r15};
        for (int i = 0; i < (x64 ? 16 : 8); ++i) r.general[i] = x64 ? g[i] : (u32)g[i];
        const u32 s[6] = {(u32)u.cs, (u32)u.ds, (u32)u.es, (u32)u.fs, (u32)u.gs, (u32)u.ss};
        std::copy(s, s + 6, r.segments);
        user_fpregs_struct f{};
        if (!trace(PTRACE_GETFPREGS, id, 0, &f)) std::memcpy(r.vectors, f.xmm_space, x64 ? 256 : 128);
        return r;
    }

    bool change(u32 id, int index, u64 value, std::string&) override {
        Task& t = tasks[id];
        if (!load(id, t)) { errno = ESRCH; return false; }
        user_regs_struct& u = t.regs;
        decltype(u.rax)* const all[16] = {&u.rax, &u.rcx, &u.rdx, &u.rbx, &u.rsp, &u.rbp, &u.rsi, &u.rdi, &u.r8, &u.r9, &u.r10, &u.r11, &u.r12, &u.r13, &u.r14, &u.r15};
        if (index == kIp) moveIp(id, t, value);
        else if (index == kFlags) u.eflags = (u32)value & ~kTrap;
        else *all[index] = value;
        t.changed = true;
        if (trace(PTRACE_SETREGS, id, 0, &u)) { t.loaded = false; return false; }
        t.changed = false;
        return true;
    }

    std::vector<Thread> threadsNow() override {
        std::vector<Thread> out;
        const std::string first = line(slurp(proc(pid) + "/comm")), own = undeleted(fileOf(linkOf(living() + "/exe"))).substr(0, 15);
        int walks = 0;
        for (auto& [id, t] : tasks) {
            Thread x{id, 0, 0, 0, line(slurp(proc(pid) + "/task/" + std::to_string(id) + "/comm")), id == mainThread, state == State::Stopped && id == stop.thread};
            if (x.name == own || (x.name == first && !x.main)) x.name.clear();
            if (load(id, t)) {
                if (state == State::Stopped) x.ip = t.regs.rip;
                t.block = x64 ? t.regs.fs_base : t.regs.gs_base;
                if (!t.start && walks < 32) {
                    ++walks;
                    t.start = startOf(id);
                }
            }
            x.start = t.start;
            x.block = t.block;
            out.push_back(std::move(x));
        }
        return out;
    }

    u64 startOf(u32 id) {
        if (id == mainThread) return entry;
        const auto r = registersOf(id);
        if (!r) return 0;
        const std::vector<Frame> all = frames(*r, 200);
        for (size_t i = all.size(); i-- > 0;) {
            const Module* m = moduleAt(modules, all[i].ip);
            if (!m || m->base == loader || m->name.rfind("libc.", 0) == 0 || m->name.rfind("libpthread", 0) == 0 || m->name.rfind("ld-", 0) == 0) continue;
            const u64 at = placed([&](const elf::Place& in) { return elf::functionAt(in, all[i].ip - (i ? 1 : 0)); });
            const std::string name = at ? nameOf(at) : "";
            if (i && (name.find("clone") != std::string::npos || name.find("!start_thread") != std::string::npos)) continue;
            return at;
        }
        return 0;
    }

    void handle(u32 id, Lock& lock) {
        Task& t = tasks[id];
        const int status = std::exchange(t.status, 0), sig = WSTOPSIG(status);
        if (status >> 16) { begin(id, lock); return; }
        siginfo_t i{};
        trace(PTRACE_GETSIGINFO, id, 0, &i);
        if (sig != SIGTRAP) { signalled(id, t, sig, i, lock); return; }
        Stop s;
        s.thread = id;
        s.address = spot(id).ip;
        s.code = SIGTRAP;
        if (std::exchange(t.hit, false)) breakAt(id, t, s, lock);
        else if (i.si_code <= 0 || i.si_code == SI_KERNEL) {
            if (t.lifted) land(id, t);
            t.step = false;
            note("The program has a breakpoint of its own before " + where(s.address));
            s.why = Why::Code;
            stopHere(lock, s);
        } else stepped(id, t, i, s, lock);
    }

    void breakAt(u32 id, Task& t, Stop& s, Lock& lock) {
        const u64 at = s.address;
        if (!planted.count(at)) return;
        if (at == hook) refresh();
        if (t.skip != at && arrived(id, t, at, s, lock)) return;
        if (planted.count(at)) t.skip = at;
    }

    void stepped(u32 id, Task& t, const siginfo_t& i, Stop& s, Lock& lock) {
        const bool was = t.lifted != 0;
        if (was) land(id, t);
        const u64 six = (u64)trace(PTRACE_PEEKUSER, id, offsetOfDebug(6), 0);
        if (six & 15) trace(PTRACE_POKEUSER, id, offsetOfDebug(6), 0);
        t.step = false;
        unpush(t, spot(id).sp);
        if (watched(id, six, s, lock) || stepDone(id, t, s, lock)) return;
        if (was || std::exchange(t.stray, false) || i.si_code == 4 || six & 15) return;
        signalled(id, t, SIGTRAP, i, lock);
    }

    void signalled(u32 id, Task& t, int sig, const siginfo_t& i, Lock& lock) {
        const bool fault = i.si_code > 0 && (sig == SIGSEGV || sig == SIGBUS || sig == SIGFPE || sig == SIGILL || sig == SIGSYS || sig == SIGTRAP);
        if (!fault && t.step && !waits(id)) { t.later.push_back(i); return; }
        if (t.lifted && fault) { land(id, t); if (!t.stepping) t.step = false; }
        t.signal = sig;
        const std::string status = slurp(proc(pid) + "/task/" + std::to_string(id) + "/status");
        const auto in = [&](const char* set) { return std::strtoull(field(status, set).c_str(), nullptr, 16) >> (sig - 1) & 1; };
        const bool caught = in("SigCgt"), last = fault ? !caught || in("SigBlk") : !caught && !in("SigIgn") && !harmless(sig);
        if (!last && !fault && sig != SIGABRT) return;
        Stop s;
        s.thread = id;
        s.address = spot(id).ip;
        s.code = (u32)sig;
        s.text = signalText(sig, i);
        note((last ? "Not handled: " : "") + s.text + " at " + where(s.address) + " in thread " + std::to_string(id));
        if (!last && !options.exceptions) return;
        s.why = Why::Exception;
        s.last = last;
        const bool swallow = stopHere(lock, s).go == Go::Swallow;
        if (const auto again = tasks.find(id); swallow && again != tasks.end()) again->second.signal = 0;
    }

    void learn(u32 id) {
        Task& t = tasks[id];
        if (load(id, t)) x64 = t.regs.cs != 0x23;
        const std::string all = slurp(living() + "/auxv");
        const size_t size = x64 ? 8 : 4;
        entry = loader = hook = 0;
        for (size_t at = 0; at + 2 * size <= all.size(); at += 2 * size) {
            u64 key = 0, v = 0;
            std::memcpy(&key, all.data() + at, size);
            std::memcpy(&v, all.data() + at + size, size);
            if (key == 7) loader = v;
            if (key == 9) entry = v;
        }
        const bool blind = all.empty();
        modules.clear();
        exports.clear();
        unwinds.clear();
        refresh();
        for (const Module& m : modules) {
            if (blind ? m.name.compare(0, 3, "ld-") != 0 && m.name.compare(0, 3, "ld.") != 0 : loader ? m.base != loader : !m.entry || m.entry != entry) continue;
            for (const auto& [rva, name] : namesOf(m)) if (name == "_dl_debug_state") hook = m.base + rva;
        }
    }

    void begin(u32 id, Lock& lock) {
        const bool again = !modules.empty();
        if (again) note("The program was replaced by " + undeleted(linkOf(proc(pid) + "/exe")));
        learn(id);
        if (!again && !isAttached && options.stopAt == StopAt::Entry && entry) temps.push_back({entry, 0, 0, Why::Entry, false});
        replant();
        if (again || isAttached || options.stopAt != StopAt::System) return;
        Stop s;
        s.why = Why::System;
        s.thread = id;
        s.address = spot(id).ip;
        stopHere(lock, s);
    }

    void pauseHere(Lock& lock, Why why) {
        quiet();
        if (over) return;
        const auto held = [&](const auto& t) { return t.second.stopped; };
        auto t = tasks.find(mainThread);
        if (t == tasks.end() || !t->second.stopped) t = std::find_if(tasks.begin(), tasks.end(), held);
        Stop s;
        s.why = why;
        s.thread = t == tasks.end() ? mainThread : t->first;
        if (why == Why::Attached) { learn(s.thread); replant(); }
        s.address = spot(s.thread).ip;
        stopHere(lock, s);
    }

    bool attach(u32 id, std::string& err) {
        pid = mainThread = id;
        size_t before = 0;
        do {
            before = tasks.size();
            DIR* const all = opendir((proc(id) + "/task").c_str());
            if (!all) { err = refusal(id, ESRCH); break; }
            while (const dirent* e = readdir(all)) {
                const u32 one = (u32)std::strtoul(e->d_name, nullptr, 10);
                if (!one || tasks.count(one)) continue;
                if (!trace(PTRACE_SEIZE, one, 0, kOptions)) { tasks[one]; continue; }
                if (tasks.empty() && err.empty()) err = refusal(id, errno);
            }
            closedir(all);
        } while (tasks.size() != before);
        if (tasks.empty()) return false;
        err.clear();
        openMemory();
        return true;
    }

    int openTerminal(std::string& name) {
        const int fd = posix_openpt(O_RDWR | O_NOCTTY | O_CLOEXEC | O_NONBLOCK);
        char path[128] = {};
        if (fd < 0) return -1;
        if (grantpt(fd) || unlockpt(fd) || ptsname_r(fd, path, sizeof path)) { close(fd); return -1; }
        termios t{};
        if (!tcgetattr(fd, &t)) { t.c_oflag &= ~(tcflag_t)ONLCR; tcsetattr(fd, TCSANOW, &t); }
        const winsize size{50, 160, 0, 0};
        ioctl(fd, TIOCSWINSZ, &size);
        name = path;
        return fd;
    }

    bool launch(const Launch& what, std::string& err) {
        std::string path = narrow(what.path), folder = narrow(what.folder), tty;
        if (path.empty()) { err = "No program to start"; return false; }
        if (char* const real = realpath(path.c_str(), nullptr)) { path = real; std::free(real); }
        else { err = errno == ENOENT ? "There is no file " + path : std::strerror(errno); return false; }
        if (folder.empty()) folder = path.substr(0, path.find_last_of('/') + 1);
        struct stat info{};
        if (!stat(path.c_str(), &info) && !S_ISREG(info.st_mode)) { err = "That isn't a program"; return false; }
        if (access(path.c_str(), X_OK)) { err = "The file isn't marked as a program. Run chmod +x on it first"; return false; }
        std::vector<std::string> words = split(narrow(what.arguments)), settings;
        words.insert(words.begin(), path);
        for (char** e = environ; e && *e; ++e) if (std::strncmp(*e, "TERM=", 5)) settings.push_back(*e);
        settings.push_back("TERM=dumb");
        std::vector<char*> arguments, environment;
        for (std::string& s : words) arguments.push_back(s.data());
        for (std::string& s : settings) environment.push_back(s.data());
        arguments.push_back(nullptr);
        environment.push_back(nullptr);
        int start[2] = {-1, -1}, failed[2] = {-1, -1};
        const auto shut = [&] { for (int* const fds : {start, failed}) for (int i = 0; i < 2; ++i) if (fds[i] >= 0) { close(fds[i]); fds[i] = -1; } };
        if (pipe2(start, O_CLOEXEC) || pipe2(failed, O_CLOEXEC)) { err = std::strerror(errno); shut(); return false; }
        terminal = openTerminal(tty);
        const pid_t child = fork();
        if (!child) {
            const auto fail = [&](int stage) {
                const int report[2] = {stage, errno};
                [[maybe_unused]] const ssize_t n = ::write(failed[1], report, sizeof report);
                _exit(127);
            };
            setsid();
            sigset_t none;
            sigemptyset(&none);
            for (int s = 1; s < 65; ++s) signal(s, SIG_DFL);
            pthread_sigmask(SIG_SETMASK, &none, nullptr);
            close(start[1]);
            char go = 0;
            if (::read(start[0], &go, 1) != 1) _exit(127);
            const int io = open(terminal >= 0 ? tty.c_str() : "/dev/null", O_RDWR | O_NOCTTY);
            for (int i = 0; io >= 0 && i < 3; ++i) dup2(io, i);
            if (syscall(SYS_close_range, 3u, ~0u, 4u)) for (int i = 3; i < 4096; ++i) fcntl(i, F_SETFD, FD_CLOEXEC);
            if (chdir(folder.c_str())) fail(1);
            execve(path.c_str(), arguments.data(), environment.data());
            fail(2);
        }
        const int error = errno;
        close(start[0]);
        close(failed[1]);
        start[0] = failed[1] = -1;
        if (child < 0) { err = std::strerror(error); shut(); return false; }
        pid = mainThread = (u32)child;
        int status = 0;
        if (trace(PTRACE_SEIZE, child, 0, kOptions | PTRACE_O_EXITKILL)) {
            err = refusal(pid, errno);
            shut();
            while (waitpid(child, &status, __WALL) < 0 && errno == EINTR) {}
            return false;
        }
        const char go = 1;
        [[maybe_unused]] const ssize_t n = ::write(start[1], &go, 1);
        while (true) {
            if (waitpid(child, &status, __WALL) < 0) { if (errno == EINTR) continue; err = std::strerror(errno); break; }
            if (WIFEXITED(status) || WIFSIGNALED(status)) {
                int report[2] = {};
                const bool told = ::read(failed[0], report, sizeof report) == sizeof report;
                err = !told ? "It ended before it started" : report[0] == 1 ? "Can't start in " + folder + ": " + std::strerror(report[1]) : report[1] == ENOEXEC ? "That isn't a program for this system" :
                      report[1] == ENOENT ? "The program needs a loader that isn't installed" : std::strerror(report[1]);
                break;
            }
            if (status >> 16 == PTRACE_EVENT_EXEC) break;
            trace(PTRACE_CONT, child, 0, status >> 16 || WSTOPSIG(status) == SIGTRAP ? 0 : WSTOPSIG(status));
        }
        shut();
        if (!err.empty()) return false;
        launched = true;
        arrive(pid, status);
        return true;
    }

    void leave() {
        alone = 0;
        quiet();
        disarm();
        const auto until = Clock::now() + milliseconds(1000);
        const auto away = [&] { return std::any_of(tasks.begin(), tasks.end(), [](const auto& t) { return !t.second.stopped && !t.second.gone; }); };
        while (!over && away() && Clock::now() < until) {
            for (auto& [id, t] : tasks) t.stuck = false;
            quiet();
            collect();
        }
        if (over) return;
        for (auto& [id, t] : tasks) {
            if (!t.stopped) continue;
            flush(id, t);
            const int pending = t.status && !(t.status >> 16) && WSTOPSIG(t.status) != SIGTRAP ? WSTOPSIG(t.status) : t.signal;
            for (const siginfo_t& i : t.later) syscall(SYS_tgkill, pid, id, i.si_signo);
            trace(PTRACE_DETACH, id, 0, pending);
        }
        note("Detached, the program keeps running");
        if (launched)
            std::thread([fd = std::exchange(terminal, -1), child = (pid_t)pid] {
                char b[4096];
                pollfd p{fd, POLLIN, 0};
                while (fd >= 0 && (poll(&p, 1, -1) > 0 || errno == EINTR)) if (const ssize_t n = ::read(fd, b, sizeof b); n <= 0 && errno != EAGAIN && errno != EINTR) break;
                int status = 0;
                while (waitpid(child, &status, 0) < 0 && errno == EINTR) {}
                if (fd >= 0) close(fd);
            }).detach();
        exit.reset();
        closed();
    }

    void closed() {
        for (int* const fd : {&memory, &terminal}) if (*fd >= 0) { close(*fd); *fd = -1; }
        ended();
        queue.clear();
        sharing.clear();
        strangers.clear();
        seen.clear();
        unwinds.clear();
        maps.clear();
        partial.clear();
        farewell.clear();
        armed = {};
        alone = 0;
        escape = 0;
        entry = loader = 0;
        launched = over = hung = stale = false;
        serve();
    }

    void run(Launch what) override {
        std::string err;
        self = std::this_thread::get_id();
        const bool ok = what.process ? attach(what.process, err) : launch(what, err);
        Lock lock(mutex);
        began = {true, err};
        live = ok;
        if (ok) state = State::Running;
        ++changes;
        ready.notify_all();
        if (!ok) { closed(); return; }
        moved = Clock::now();
        if (isAttached) pauseHere(lock, Why::Attached);
        while (true) {
            if (over) {
                drain();
                say();
                if (!farewell.empty()) note(farewell);
                closed();
                return;
            }
            serve();
            if (wantKill) finish();
            else if (const u32 id = next()) { handle(id, lock); moved = Clock::now(); continue; }
            else if (!alone && wantDetach) { leave(); if (state == State::None) return; continue; }
            else if (!alone && wantPause) { pauseHere(lock, Why::Pause); continue; }
            if (alone && Clock::now() - aloneSince > milliseconds(100)) alone = 0;
            if (std::exchange(stale, false)) replant();
            if (!wantKill) resumeAll();
            if (collect()) { moved = Clock::now(); continue; }
            if (!over) nap(lock, false);
        }
    }

    bool console() const override { return terminal >= 0 && !hung; }

    void type(const std::string& text) override {
        const std::string all = text + "\n";
        if (terminal >= 0) [[maybe_unused]] const ssize_t n = ::write(terminal, all.data(), all.size());
    }
};

}

std::unique_ptr<Debugger::Impl> Debugger::Impl::create() { return std::make_unique<Linux>(); }

}
