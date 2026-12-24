#include "debugger/Debugger.h"
#include "debugger/Remote.h"
#include "disasm/Disassembler.h"
#include <winsock2.h>
#include <windows.h>
#include <tlhelp32.h>
#include <algorithm>
#include <condition_variable>
#include <cstdio>
#include <cstring>
#include <map>
#include <mutex>
#include <set>
#include <thread>

namespace velocity_dism::debugger {

namespace {

constexpr DWORD kBreak = 0x80000003, kBreak32 = 0x4000001F, kStep = 0x80000004, kStep32 = 0x4000001E;
constexpr DWORD kCppThrow = 0xE06D7363, kThreadName = 0x406D1388, kPrint = 0x40010006, kPrintWide = 0x4001000A, kReplyLater = 0x40010001;
constexpr u32   kTrap = 0x100, kResume = 0x10000;

std::string utf8(const std::wstring& w) {
    const int n = WideCharToMultiByte(CP_UTF8, 0, w.c_str(), (int)w.size(), nullptr, 0, nullptr, nullptr);
    std::string s((size_t)std::max(n, 0), '\0');
    WideCharToMultiByte(CP_UTF8, 0, w.c_str(), (int)w.size(), s.data(), n, nullptr, nullptr);
    return s;
}

std::string lower(std::string s) {
    for (char& c : s) if (c >= 'A' && c <= 'Z') c += 32;
    return s;
}

std::string fileOf(const std::string& path) { return path.substr(path.find_last_of("\\/") + 1); }

std::string hex(u64 v) {
    char b[24];
    std::snprintf(b, sizeof b, "%llX", (unsigned long long)v);
    return b;
}

std::string systemText(DWORD code) {
    wchar_t* w = nullptr;
    const DWORD n = FormatMessageW(FORMAT_MESSAGE_ALLOCATE_BUFFER | FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_IGNORE_INSERTS, nullptr, code, 0, (LPWSTR)&w, 0, nullptr);
    std::string s = n ? utf8(std::wstring(w, n)) : "error " + std::to_string(code);
    if (w) LocalFree(w);
    while (!s.empty() && (s.back() == '\n' || s.back() == '\r' || s.back() == ' ' || s.back() == '.')) s.pop_back();
    return s;
}

const char* exceptionName(DWORD code) {
    switch (code) {
        case 0xC0000005: return "Access violation";
        case 0xC0000006: return "In page error";
        case 0xC0000008: return "Invalid handle";
        case 0xC000001D: return "Illegal instruction";
        case 0xC0000025: return "Noncontinuable exception";
        case 0xC000008C: return "Array bounds exceeded";
        case 0xC000008D: return "Float denormal operand";
        case 0xC000008E: return "Float division by zero";
        case 0xC000008F: return "Float inexact result";
        case 0xC0000090: return "Float invalid operation";
        case 0xC0000091: return "Float overflow";
        case 0xC0000092: return "Float stack check";
        case 0xC0000093: return "Float underflow";
        case 0xC0000094: return "Integer division by zero";
        case 0xC0000095: return "Integer overflow";
        case 0xC0000096: return "Privileged instruction";
        case 0xC00000FD: return "Stack overflow";
        case 0xC0000374: return "Heap corruption";
        case 0xC0000409: return "Stack buffer overrun";
        case 0x80000001: return "Guard page";
        case 0x80000002: return "Datatype misalignment";
        case kCppThrow:  return "C++ exception";
        default:         return "Exception";
    }
}

struct Context {
    bool wide = false;
#ifdef _WIN64
    CONTEXT big{};
#endif
    WOW64_CONTEXT small{};

    enum Part : DWORD { kControl = 1, kInteger = 2, kSegments = 4, kFloat = 8, kDebug = 16, kExtended = 32 };

    bool load(HANDLE h, DWORD parts) {
#ifdef _WIN64
        if (wide) { big.ContextFlags = 0x100000 | (parts & 31); return GetThreadContext(h, &big) != 0; }
        small.ContextFlags = 0x10000 | parts;
        return Wow64GetThreadContext(h, &small) != 0;
#else
        small.ContextFlags = 0x10000 | parts;
        return GetThreadContext(h, reinterpret_cast<CONTEXT*>(&small)) != 0;
#endif
    }
    bool store(HANDLE h) {
#ifdef _WIN64
        return wide ? SetThreadContext(h, &big) != 0 : Wow64SetThreadContext(h, &small) != 0;
#else
        return SetThreadContext(h, reinterpret_cast<CONTEXT*>(&small)) != 0;
#endif
    }
#ifdef _WIN64
    template <class F> auto pick(F&& f) { return wide ? f(big) : f(small); }
    u64  ip() const { return wide ? big.Rip : small.Eip; }
    u64  sp() const { return wide ? big.Rsp : small.Esp; }
    void setIp(u64 v) { if (wide) big.Rip = v; else small.Eip = (DWORD)v; }
    u32  flags() const { return wide ? big.EFlags : small.EFlags; }
    void setFlags(u32 v) { if (wide) big.EFlags = v; else small.EFlags = v; }
    u64  debug(int i) const { return wide ? (&big.Dr0)[i < 4 ? i : i - 2] : (&small.Dr0)[i < 4 ? i : i - 2]; }
    void setDebug(int i, u64 v) { if (wide) (&big.Dr0)[i < 4 ? i : i - 2] = v; else (&small.Dr0)[i < 4 ? i : i - 2] = (DWORD)v; }
#else
    u64  ip() const { return small.Eip; }
    u64  sp() const { return small.Esp; }
    void setIp(u64 v) { small.Eip = (DWORD)v; }
    u32  flags() const { return small.EFlags; }
    void setFlags(u32 v) { small.EFlags = v; }
    u64  debug(int i) const { return (&small.Dr0)[i < 4 ? i : i - 2]; }
    void setDebug(int i, u64 v) { (&small.Dr0)[i < 4 ? i : i - 2] = (DWORD)v; }
#endif
};

struct Handle {
    HANDLE h = nullptr;
    Handle(HANDLE x = nullptr) : h(x == INVALID_HANDLE_VALUE ? nullptr : x) {}
    ~Handle() { if (h) CloseHandle(h); }
    Handle(const Handle&) = delete;
    Handle& operator=(const Handle&) = delete;
};

int bitsOf(HANDLE process) {
    USHORT own = 0, native = 0;
    static const auto newer = reinterpret_cast<BOOL(WINAPI*)(HANDLE, USHORT*, USHORT*)>(GetProcAddress(GetModuleHandleW(L"kernel32.dll"), "IsWow64Process2"));
    if (newer && newer(process, &own, &native)) return own ? 32 : native == IMAGE_FILE_MACHINE_I386 ? 32 : 64;
    BOOL wow = FALSE;
    SYSTEM_INFO si{};
    GetNativeSystemInfo(&si);
    if (si.wProcessorArchitecture == PROCESSOR_ARCHITECTURE_INTEL) return 32;
    return IsWow64Process(process, &wow) && wow ? 32 : 64;
}

std::wstring imagePathOf(HANDLE process) {
    std::wstring s(32768, L'\0');
    DWORD n = (DWORD)s.size();
    s.resize(QueryFullProcessImageNameW(process, 0, s.data(), &n) ? n : 0);
    return s;
}

std::string pathOfFile(HANDLE file) {
    std::wstring s(32768, L'\0');
    const DWORD n = file ? GetFinalPathNameByHandleW(file, s.data(), (DWORD)s.size(), 0) : 0;
    s.resize(n < s.size() ? n : 0);
    if (s.rfind(L"\\\\?\\UNC\\", 0) == 0) s = L"\\" + s.substr(7);
    else if (s.rfind(L"\\\\?\\", 0) == 0) s = s.substr(4);
    return utf8(s);
}

std::wstring threadLabel(HANDLE h) {
    static const auto get = reinterpret_cast<HRESULT(WINAPI*)(HANDLE, PWSTR*)>(GetProcAddress(GetModuleHandleW(L"kernelbase.dll"), "GetThreadDescription"));
    PWSTR w = nullptr;
    std::wstring s;
    if (get && SUCCEEDED(get(h, &w)) && w) s = w;
    if (w) LocalFree(w);
    return s;
}

void allowDebugging() {
    HANDLE token = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &token)) return;
    TOKEN_PRIVILEGES p{};
    p.PrivilegeCount = 1;
    p.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
    if (LookupPrivilegeValueW(nullptr, L"SeDebugPrivilege", &p.Privileges[0].Luid)) AdjustTokenPrivileges(token, FALSE, &p, 0, nullptr, nullptr);
    CloseHandle(token);
}

}

bool canDebug(bool x64) { return !x64 || sizeof(void*) == 8; }

std::vector<Process> processes() {
    std::vector<Process> out;
    const Handle snap(CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0));
    PROCESSENTRY32W e{};
    e.dwSize = sizeof e;
    if (!snap.h || !Process32FirstW(snap.h, &e)) return out;
    do {
        if (!e.th32ProcessID || e.th32ProcessID == 4 || e.th32ProcessID == GetCurrentProcessId()) continue;
        Process p;
        p.id = e.th32ProcessID;
        p.name = utf8(e.szExeFile);
        const Handle h(OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, p.id));
        if (h.h) { p.path = utf8(imagePathOf(h.h)); p.x64 = bitsOf(h.h) == 64; }
        p.here = h.h && canDebug(p.x64);
        out.push_back(std::move(p));
    } while (Process32NextW(snap.h, &e));
    std::sort(out.begin(), out.end(), [](const Process& a, const Process& b) { const std::string x = lower(a.name), y = lower(b.name); return x != y ? x < y : a.id < b.id; });
    return out;
}

struct Debugger::Impl {
    mutable std::mutex      mutex;
    std::condition_variable wake, ready;
    std::thread             worker;

    struct Task {
        HANDLE h = nullptr;
        u64    start = 0, block = 0;
        std::string name;
        u64    skip = 0;
        bool   stepping = false, tracing = false, pushed = false, stray = false;
        Go     how = Go::Into;
        Ranges line;
        bool inside(u64 at) const { return std::any_of(line.begin(), line.end(), [&](const auto& r) { return at >= r.first && at < r.second; }); }
    };
    struct Temp { u64 address = 0; u32 thread = 0; u64 sp = 0; Why why = Why::Step; bool trace = false; };
    struct Lift { u32 thread = 0; u64 address = 0; std::vector<u32> held; };
    struct Command { Go go = Go::Continue; u32 thread = 0; u64 to = 0; Ranges line; };

    Options  options;
    Identity identity;
    u64      chosen = 0;

    State  state = State::None;
    u64    changes = 0, stops = 0;
    Stop   stop;
    HANDLE process = nullptr;
    u32    pid = 0, mainThread = 0;
    bool   x64 = true, isAttached = false;
    std::optional<u32> exit;

    std::map<u32, Task>   tasks;
    std::vector<Module>   modules;
    std::map<u64, Names>  exports;

    std::vector<Breakpoint> points;
    int                     nextId = 1;
    std::map<u64, u8>       planted;
    std::set<u64>           removed;
    std::vector<Temp>       temps;
    std::set<u32>           owed;
    Lift                    lift;
    int                     systemBreaks = 0;

    std::optional<Command> command;
    bool wantPause = false, wantKill = false, wantDetach = false;

    std::vector<std::string> lines;
    size_t                   dropped = 0;

    struct Began { bool done = false; std::string err; } began;

    bool busy() const { return command || wantKill || wantDetach; }

    void note(const std::string& s) {
        if (lines.size() >= 20000) { lines.erase(lines.begin(), lines.begin() + 5000); dropped += 5000; }
        lines.push_back(s);
        ++changes;
    }

    size_t rawRead(u64 at, void* out, size_t n) const {
        const u64 most = sizeof(void*) == 4 ? 0x100000000ull : ~0ull;
        if (!process || at >= most) return 0;
        n = (size_t)std::min<u64>(n, most - at);
        const auto part = [&](size_t from, size_t count) {
            SIZE_T got = 0;
            return ReadProcessMemory(process, reinterpret_cast<LPCVOID>((uintptr_t)(at + from)), (u8*)out + from, count, &got) && got == count;
        };
        if (!n || part(0, n)) return n;
        size_t done = 0;
        while (done < n) {
            const size_t page = std::min<size_t>(n - done, 0x1000 - (size_t)((at + done) & 0xFFF));
            if (!part(done, page)) break;
            done += page;
        }
        return done;
    }

    size_t read(u64 at, void* out, size_t n) const {
        const size_t got = rawRead(at, out, n);
        for (auto it = planted.lower_bound(at); it != planted.end() && it->first < at + got; ++it)
            if (it->first != lift.address || !lift.thread) ((u8*)out)[it->first - at] = it->second;
        return got;
    }
    Reader reader() const { return [this](u64 at, void* out, size_t n) { return read(at, out, n); }; }

    bool rawWrite(u64 at, const void* from, size_t n) const {
        SIZE_T put = 0;
        void* const to = reinterpret_cast<void*>((uintptr_t)at);
        bool ok = WriteProcessMemory(process, to, from, n, &put) && put == n;
        if (!ok) {
            DWORD old = 0;
            if (VirtualProtectEx(process, to, n, PAGE_EXECUTE_READWRITE, &old)) {
                ok = WriteProcessMemory(process, to, from, n, &put) && put == n;
                VirtualProtectEx(process, to, n, old, &old);
            }
        }
        FlushInstructionCache(process, to, n);
        return ok;
    }

    std::string where(u64 address) const {
        const Module* m = moduleAt(modules, address);
        return m ? m->name + "+" + hex(address - m->base) : hex(address);
    }

    const Module* programModule() const {
        for (const Module& m : modules) if (m.program) return &m;
        return nullptr;
    }

    void pickProgram() {
        Module* best = nullptr;
        int score = 0;
        for (Module& m : modules) {
            m.program = false;
            Headers h;
            int s = 0;
            if (m.base == chosen) s = 4;
            else if (identity.size && readHeaders(reader(), m.base, h) && h.stamp == identity.stamp && h.size == identity.size) s = 3;
            else if (!identity.file.empty() && lower(m.name) == lower(identity.file)) s = 2;
            if (s > score) { score = s; best = &m; }
        }
        if (best) best->program = true;
        resolve();
    }

    void resolve() {
        for (Breakpoint& b : points) {
            u64 address = 0;
            if (b.at.module == "*") address = b.at.rva;
            else
                for (const Module& m : modules)
                    if (b.at.module.empty() ? m.program : lower(m.name) == lower(b.at.module)) { address = b.at.rva < m.size ? m.base + b.at.rva : 0; break; }
            if (address != b.address) b.problem.clear();
            b.address = process ? address : 0;
        }
        replant();
        arm();
        ++changes;
    }

    void replant() {
        if (!process) { planted.clear(); return; }
        std::map<u64, Breakpoint*> want;
        for (Breakpoint& b : points) if (b.enabled && b.kind == Kind::Code && b.address) want[b.address] = &b;
        for (const Temp& t : temps) want.try_emplace(t.address, nullptr);
        for (auto it = planted.begin(); it != planted.end();) {
            if (want.count(it->first)) { ++it; continue; }
            if (it->first != lift.address || !lift.thread) rawWrite(it->first, &it->second, 1);
            removed.insert(it->first);
            it = planted.erase(it);
        }
        for (const auto& [at, b] : want) {
            if (planted.count(at)) continue;
            u8 old = 0;
            const u8 stopByte = 0xCC;
            if (rawRead(at, &old, 1) != 1 || !rawWrite(at, &stopByte, 1)) { if (b) b->problem = "Can't write to this address"; continue; }
            if (b) b->problem.clear();
            planted[at] = old;
            removed.erase(at);
        }
    }

    std::vector<Breakpoint*> watches() {
        std::vector<Breakpoint*> out;
        for (Breakpoint& b : points) if (b.enabled && b.kind != Kind::Code && b.address && out.size() < 4) out.push_back(&b);
        return out;
    }

    void armThread(HANDLE h, const std::vector<Breakpoint*>& all) {
        Context c;
        c.wide = x64;
        if (!c.load(h, Context::kDebug)) return;
        u64 seven = 0;
        for (size_t i = 0; i < 4; ++i) {
            c.setDebug((int)i, i < all.size() ? all[i]->address : 0);
            if (i >= all.size()) continue;
            const u64 kind = all[i]->kind == Kind::Execute ? 0 : all[i]->kind == Kind::Write ? 1 : 3;
            const u64 size = all[i]->kind == Kind::Execute || all[i]->size == 1 ? 0 : all[i]->size == 2 ? 1 : all[i]->size == 4 ? 3 : 2;
            seven |= 1ull << (i * 2) | (kind | size << 2) << (16 + i * 4);
        }
        if (seven) seven |= 0x100;
        c.setDebug(6, 0);
        c.setDebug(7, seven);
        c.store(h);
    }

    void arm() {
        if (!process) return;
        const auto all = watches();
        for (auto& [id, t] : tasks) {
            const bool hold = state == State::Running && SuspendThread(t.h) != (DWORD)-1;
            armThread(t.h, all);
            if (hold) ResumeThread(t.h);
        }
    }

    bool instructionAt(u64 at, disasm::Instruction& insn) const {
        u8 b[16] = {};
        const size_t n = read(at, b, sizeof b);
        return n && disasm::Disassembler(x64 ? Bitness::Bits64 : Bitness::Bits32).decode(at, b, n, insn);
    }

    static bool repeats(const disasm::Instruction& i) {
        if (i.category != ZYDIS_CATEGORY_STRINGOP) return false;
        for (int k = 0; k < i.length; ++k) {
            if (i.bytes[k] == 0xF2 || i.bytes[k] == 0xF3) return true;
            if (i.bytes[k] != 0x66 && i.bytes[k] != 0x67 && (i.bytes[k] & 0xF0) != 0x40) return false;
        }
        return false;
    }

    static bool leavesProgram(const disasm::Instruction& i) {
        return i.category == ZYDIS_CATEGORY_SYSCALL || i.category == ZYDIS_CATEGORY_INTERRUPT || i.mnemonic == ZYDIS_MNEMONIC_SYSENTER || i.bytes[0] == 0xEA ||
               (i.length >= 6 && ((i.bytes[0] == 0x64 && i.bytes[1] == 0xFF && i.bytes[2] == 0x15) || (i.bytes[0] == 0x65 && i.bytes[1] == 0xFF)));
    }

    bool setTrap(Task& t, bool on) {
        Context c;
        c.wide = x64;
        if (!c.load(t.h, Context::kControl)) return false;
        c.setFlags(on ? c.flags() | kTrap : c.flags() & ~kTrap);
        return c.store(t.h);
    }

    void beginLift(u32 id, u64 address) {
        Task& t = tasks[id];
        const auto it = planted.find(address);
        if (it == planted.end()) return;
        rawWrite(address, &it->second, 1);
        lift = {id, address, {}};
        disasm::Instruction insn;
        if (instructionAt(address, insn) && !leavesProgram(insn))
            for (auto& [other, o] : tasks) if (other != id && SuspendThread(o.h) != (DWORD)-1) lift.held.push_back(other);
        setTrap(t, true);
    }

    void endLift() {
        if (!lift.thread) return;
        const Lift was = std::exchange(lift, {});
        const u8 stopByte = 0xCC;
        if (planted.count(was.address)) rawWrite(was.address, &stopByte, 1);
        for (u32 id : was.held) if (const auto t = tasks.find(id); t != tasks.end()) ResumeThread(t->second.h);
        if (const auto t = tasks.find(was.thread); t != tasks.end()) t->second.skip = 0;
    }

    void forget() {
        for (auto& [id, t] : tasks) {
            if (t.stepping || t.tracing) { setTrap(t, false); t.stray = t.stepping; }
            t.stepping = t.tracing = t.pushed = false;
            t.line.clear();
        }
        temps.clear();
        replant();
    }

    void prepareStep(u32 id) {
        Task& t = tasks[id];
        disasm::Instruction insn;
        Context c;
        c.wide = x64;
        c.load(t.h, Context::kControl);
        t.pushed = instructionAt(c.ip(), insn) && (insn.mnemonic == ZYDIS_MNEMONIC_PUSHF || insn.mnemonic == ZYDIS_MNEMONIC_PUSHFD || insn.mnemonic == ZYDIS_MNEMONIC_PUSHFQ);
        t.stepping = true;
        t.stray = false;
        setTrap(t, true);
    }

    void stepOver(u32 id, bool trace) {
        Task& t = tasks[id];
        Context c;
        c.wide = x64;
        c.load(t.h, Context::kControl);
        disasm::Instruction insn;
        if (instructionAt(c.ip(), insn) && (insn.isCall() || repeats(insn))) {
            temps.push_back({c.ip() + insn.length, id, c.sp(), Why::Step, trace});
            replant();
        } else prepareStep(id);
    }

    void lineOn(u32 id) { if (tasks[id].how == Go::Over) stepOver(id, false); else prepareStep(id); }

    void traceOn(u32 id) {
        Task& t = tasks[id];
        Context c;
        c.wide = x64;
        c.load(t.h, Context::kControl);
        disasm::Instruction insn;
        t.tracing = true;
        if (instructionAt(c.ip(), insn) && insn.isReturn()) { t.tracing = false; prepareStep(id); return; }
        stepOver(id, true);
    }

    std::optional<Registers> registersOf(u32 id) const {
        const auto t = tasks.find(id);
        if (t == tasks.end()) return std::nullopt;
        Context c;
        c.wide = x64;
        if (!c.load(t->second.h, Context::kControl | Context::kInteger | Context::kSegments | Context::kFloat | (x64 ? 0 : Context::kExtended))) return std::nullopt;
        Registers r;
        r.x64 = x64;
        r.ip = c.ip();
        r.flags = c.flags();
#ifdef _WIN64
        if (x64) {
            const DWORD64* g = &c.big.Rax;
            for (int i = 0; i < 16; ++i) r.general[i] = g[i];
            const u32 s[6] = {c.big.SegCs, c.big.SegDs, c.big.SegEs, c.big.SegFs, c.big.SegGs, c.big.SegSs};
            std::copy(s, s + 6, r.segments);
            std::memcpy(r.vectors, c.big.FltSave.XmmRegisters, sizeof r.vectors);
            return r;
        }
#endif
        const u32 g[8] = {c.small.Eax, c.small.Ecx, c.small.Edx, c.small.Ebx, c.small.Esp, c.small.Ebp, c.small.Esi, c.small.Edi};
        std::copy(g, g + 8, r.general);
        const u32 s[6] = {c.small.SegCs, c.small.SegDs, c.small.SegEs, c.small.SegFs, c.small.SegGs, c.small.SegSs};
        std::copy(s, s + 6, r.segments);
        std::memcpy(r.vectors, c.small.ExtendedRegisters + 160, 128);
        return r;
    }

    void prepare(const Command& c) {
        const u32 id = tasks.count(c.thread) ? c.thread : stop.thread;
        const auto it = tasks.find(id);
        if (it == tasks.end()) return;
        Task& t = it->second;
        Context now;
        now.wide = x64;
        if (now.load(t.h, Context::kControl)) {
            t.skip = planted.count(now.ip()) ? now.ip() : 0;
            for (const Breakpoint* b : watches()) if (b->kind == Kind::Execute && b->address == now.ip()) { now.setFlags(now.flags() | kResume); now.store(t.h); }
        }
        if (c.to) {
            temps.push_back({c.to, 0, 0, Why::RunTo, false});
            replant();
            return;
        }
        t.how = c.go;
        t.line = c.line;
        switch (c.go) {
            case Go::Into: prepareStep(id); break;
            case Go::Over: stepOver(id, false); break;
            case Go::Out: {
                const auto r = registersOf(id);
                const auto up = r ? callerOf(reader(), modules, *r) : std::nullopt;
                if (up) { temps.push_back({up->ip, id, up->slot + 1, Why::Step, false}); replant(); }
                else traceOn(id);
                break;
            }
            default: break;
        }
    }

    Command stopHere(std::unique_lock<std::mutex>& lock, Stop s) {
        forget();
        wantPause = false;
        s.id = ++stops;
        stop = s;
        state = State::Stopped;
        ++changes;
        ready.notify_all();
        command.reset();
        wake.wait(lock, [&] { return busy(); });
        Command c = command.value_or(Command{});
        command.reset();
        if (wantKill) { TerminateProcess(process, 1); state = State::Running; ++changes; return c; }
        if (wantDetach) { disarm(); state = State::Running; ++changes; return c; }
        prepare(c);
        state = State::Running;
        ++changes;
        return c;
    }

    void disarm() {
        forget();
        for (Breakpoint& b : points) b.address = 0;
        replant();
        const std::vector<Breakpoint*> none;
        for (auto& [id, t] : tasks) armThread(t.h, none);
    }

    void pauseHere(std::unique_lock<std::mutex>& lock) {
        std::vector<u32> held;
        for (auto& [id, t] : tasks) if (SuspendThread(t.h) != (DWORD)-1) held.push_back(id);
        const u32 id = tasks.count(mainThread) ? mainThread : tasks.empty() ? 0 : tasks.begin()->first;
        const auto r = registersOf(id);
        Stop s;
        s.why = Why::Pause;
        s.thread = id;
        s.address = r ? r->ip : 0;
        stopHere(lock, s);
        for (u32 h : held) if (const auto t = tasks.find(h); t != tasks.end()) ResumeThread(t->second.h);
    }

    void addTask(u32 id, HANDLE h, u64 start, u64 block) {
        Task t;
        t.h = h;
        t.start = start;
        t.block = block;
        tasks[id] = t;
        armThread(h, watches());
        if (lift.thread && !lift.held.empty() && SuspendThread(h) != (DWORD)-1) lift.held.push_back(id);
    }

    void addModule(u64 base, HANDLE file) {
        Module m;
        Headers h;
        m.base = base;
        m.path = pathOfFile(file);
        if (file) CloseHandle(file);
        m.name = fileOf(m.path);
        if (readHeaders(reader(), base, h)) { m.size = h.size; m.entry = h.entry ? base + h.entry : 0; m.x64 = h.x64; }
        else m.size = 0x1000;
        if (m.name.empty()) m.name = hex(base);
        modules.push_back(m);
        exports.erase(base);
        note("Loaded " + (m.path.empty() ? m.name : m.path) + " at " + hex(base));
        pickProgram();
    }

    std::string text(u64 at, size_t n, bool wide) const {
        n = std::min<size_t>(n, 4096);
        if (wide) {
            std::wstring w(n, L'\0');
            w.resize(rawRead(at, w.data(), n * 2) / 2);
            w.resize(wcsnlen(w.data(), w.size()));
            return utf8(w);
        }
        std::string s(n, '\0');
        s.resize(rawRead(at, s.data(), n));
        s.resize(strnlen(s.data(), s.size()));
        std::wstring w(s.size(), L'\0');
        w.resize((size_t)std::max(0, MultiByteToWideChar(CP_ACP, 0, s.c_str(), (int)s.size(), w.data(), (int)w.size())));
        return utf8(w);
    }

    DWORD handle(const DEBUG_EVENT& ev, std::unique_lock<std::mutex>& lock) {
        switch (ev.dwDebugEventCode) {
            case CREATE_PROCESS_DEBUG_EVENT: {
                const auto& i = ev.u.CreateProcessInfo;
                process = i.hProcess;
                pid = ev.dwProcessId;
                mainThread = ev.dwThreadId;
                x64 = bitsOf(process) == 64;
                systemBreaks = x64 ? 1 : 2;
#ifndef _WIN64
                systemBreaks = 1;
#endif
                state = State::Running;
                addTask(ev.dwThreadId, i.hThread, (u64)(uintptr_t)i.lpStartAddress, (u64)(uintptr_t)i.lpThreadLocalBase);
                addModule((u64)(uintptr_t)i.lpBaseOfImage, i.hFile);
                if (!isAttached && options.stopAt == StopAt::Entry && !modules.empty() && modules[0].entry) { temps.push_back({modules[0].entry, 0, 0, Why::Entry, false}); replant(); }
                return DBG_CONTINUE;
            }
            case CREATE_THREAD_DEBUG_EVENT: {
                const auto& i = ev.u.CreateThread;
                addTask(ev.dwThreadId, i.hThread, (u64)(uintptr_t)i.lpStartAddress, (u64)(uintptr_t)i.lpThreadLocalBase);
                ++changes;
                return DBG_CONTINUE;
            }
            case EXIT_THREAD_DEBUG_EVENT: {
                if (lift.thread == ev.dwThreadId) endLift();
                owed.erase(ev.dwThreadId);
                std::erase_if(temps, [&](const Temp& t) { return t.thread == ev.dwThreadId; });
                tasks.erase(ev.dwThreadId);
                replant();
                ++changes;
                return DBG_CONTINUE;
            }
            case LOAD_DLL_DEBUG_EVENT:
                addModule((u64)(uintptr_t)ev.u.LoadDll.lpBaseOfDll, ev.u.LoadDll.hFile);
                return DBG_CONTINUE;
            case UNLOAD_DLL_DEBUG_EVENT: {
                const u64 base = (u64)(uintptr_t)ev.u.UnloadDll.lpBaseOfDll;
                for (const Module& m : modules)
                    if (m.base == base) {
                        note("Unloaded " + m.name);
                        for (auto it = planted.lower_bound(base); it != planted.end() && it->first < base + m.size;) it = planted.erase(it);
                    }
                std::erase_if(modules, [&](const Module& m) { return m.base == base; });
                exports.erase(base);
                pickProgram();
                return DBG_CONTINUE;
            }
            case OUTPUT_DEBUG_STRING_EVENT: {
                const auto& i = ev.u.DebugString;
                std::string s = text((u64)(uintptr_t)i.lpDebugStringData, i.nDebugStringLength, i.fUnicode != 0);
                while (!s.empty() && (s.back() == '\n' || s.back() == '\r')) s.pop_back();
                note("Program: " + s);
                return DBG_CONTINUE;
            }
            case EXIT_PROCESS_DEBUG_EVENT:
                exit = ev.u.ExitProcess.dwExitCode;
                note("The program ended with code " + std::to_string((i32)*exit) + " (0x" + hex(*exit) + ")");
                return DBG_CONTINUE;
            case EXCEPTION_DEBUG_EVENT:
                return exception(ev.dwThreadId, ev.u.Exception.ExceptionRecord, ev.u.Exception.dwFirstChance != 0, lock);
            default:
                return DBG_CONTINUE;
        }
    }

    DWORD exception(u32 id, const EXCEPTION_RECORD& r, bool first, std::unique_lock<std::mutex>& lock) {
        if (lift.thread && lift.thread != id && !lift.held.empty()) { owed.insert(id); return kReplyLater; }
        owed.erase(id);
        const auto found = tasks.find(id);
        if (found == tasks.end()) return DBG_EXCEPTION_NOT_HANDLED;
        Task& t = found->second;
        const u64 at = (u64)(uintptr_t)r.ExceptionAddress;
        Stop s;
        s.thread = id;
        s.address = at;
        s.code = r.ExceptionCode;
        if (first && (r.ExceptionCode == kBreak || r.ExceptionCode == kBreak32)) return breakAt(id, t, at, s, lock);
        if (first && (r.ExceptionCode == kStep || r.ExceptionCode == kStep32)) return stepped(id, t, s, lock);
        if (lift.thread == id) { endLift(); if (!t.stepping) setTrap(t, false); }
        if (first && r.ExceptionCode == kThreadName && r.NumberParameters >= 3) {
            const std::string name = text((u64)r.ExceptionInformation[1], 256, false);
            const u32 of = (u32)r.ExceptionInformation[2];
            if (const auto o = tasks.find(of == ~0u ? id : of); o != tasks.end()) o->second.name = name;
            return DBG_EXCEPTION_NOT_HANDLED;
        }
        if (r.ExceptionCode == kPrint || r.ExceptionCode == kPrintWide) return DBG_EXCEPTION_NOT_HANDLED;
        char code[16];
        std::snprintf(code, sizeof code, "0x%08lX", (unsigned long)r.ExceptionCode);
        s.text = std::string(exceptionName(r.ExceptionCode)) + " (" + code + ")";
        if (r.ExceptionCode == EXCEPTION_ACCESS_VIOLATION && r.NumberParameters >= 2)
            s.text += (r.ExceptionInformation[0] == 0 ? " reading " : r.ExceptionInformation[0] == 1 ? " writing " : " executing ") + hex((u64)r.ExceptionInformation[1]);
        note((first ? "" : "Unhandled: ") + s.text + " at " + where(at) + " in thread " + std::to_string(id));
        if (first && (!options.exceptions || r.ExceptionCode == kCppThrow)) return DBG_EXCEPTION_NOT_HANDLED;
        s.why = Why::Exception;
        s.last = !first;
        return stopHere(lock, s).go == Go::Swallow ? DBG_CONTINUE : DBG_EXCEPTION_NOT_HANDLED;
    }

    void moveIp(Task& t, u64 to) {
        Context c;
        c.wide = x64;
        if (!c.load(t.h, Context::kControl)) return;
        c.setIp(to);
        c.setFlags(c.flags() & ~kTrap);
        c.store(t.h);
    }

    DWORD breakAt(u32 id, Task& t, u64 at, Stop& s, std::unique_lock<std::mutex>& lock) {
        if (lift.thread && lift.thread != id && lift.address == at) { moveIp(t, at); return DBG_CONTINUE; }
        if (planted.count(at) && lift.thread != id) {
            moveIp(t, at);
            if (t.skip == at) { beginLift(id, at); return DBG_CONTINUE; }
            Context c;
            c.wide = x64;
            c.load(t.h, Context::kControl);
            for (size_t i = 0; i < temps.size(); ++i) {
                const Temp hit = temps[i];
                if (hit.address != at || (hit.thread && hit.thread != id) || (hit.sp && c.sp() < hit.sp)) continue;
                temps.erase(temps.begin() + i);
                replant();
                if (hit.trace && t.tracing) {
                    if (planted.count(at)) t.skip = at;
                    traceOn(id);
                    return DBG_CONTINUE;
                }
                if (hit.why == Why::Step && t.inside(at) && !planted.count(at)) { lineOn(id); return DBG_CONTINUE; }
                s.why = hit.why;
                stopHere(lock, s);
                return DBG_CONTINUE;
            }
            for (Breakpoint& b : points)
                if (b.enabled && b.kind == Kind::Code && b.address == at) {
                    ++b.hits;
                    s.why = Why::Breakpoint;
                    s.breakpoint = b.id;
                    stopHere(lock, s);
                    return DBG_CONTINUE;
                }
            t.skip = at;
            beginLift(id, at);
            return DBG_CONTINUE;
        }
        u8 now = 0;
        if (removed.count(at) && rawRead(at, &now, 1) == 1 && now != 0xCC) { moveIp(t, at); if (t.stepping) setTrap(t, true); return DBG_CONTINUE; }
        if (systemBreaks > 0) {
            --systemBreaks;
            if (isAttached && !stops) {
                const u32 of = tasks.count(mainThread) ? mainThread : id;
                const auto r = registersOf(of);
                s.why = Why::Attached;
                s.thread = of;
                s.address = r ? r->ip : at;
                stopHere(lock, s);
            } else if (!isAttached && !systemBreaks && options.stopAt == StopAt::System) {
                s.why = Why::System;
                stopHere(lock, s);
            }
            return DBG_CONTINUE;
        }
        if (lift.thread == id) endLift();
        note("The program has a breakpoint of its own at " + where(at));
        s.why = Why::Code;
        stopHere(lock, s);
        return DBG_CONTINUE;
    }

    DWORD stepped(u32 id, Task& t, Stop& s, std::unique_lock<std::mutex>& lock) {
        const bool lifted = lift.thread == id;
        if (lifted) endLift();
        Context c;
        c.wide = x64;
        c.load(t.h, Context::kControl | Context::kDebug);
        const u64 six = c.debug(6);
        c.setDebug(6, 0);
        c.setFlags(c.flags() & ~kTrap);
        c.store(t.h);
        s.address = c.ip();
        if (t.pushed) {
            t.pushed = false;
            u32 saved = 0;
            if (rawRead(c.sp(), &saved, 4) == 4) { saved &= ~kTrap; rawWrite(c.sp(), &saved, 4); }
        }
        const bool stepping = t.stepping;
        const auto all = watches();
        for (size_t i = 0; i < all.size(); ++i)
            if (six >> i & 1) {
                Breakpoint& b = *all[i];
                ++b.hits;
                s.why = b.kind == Kind::Execute ? Why::Breakpoint : Why::Watch;
                s.breakpoint = b.id;
                if (b.kind != Kind::Execute) s.text = std::string(b.kind == Kind::Write ? "written " : "read or written ") + where(b.address);
                const u64 at = b.kind == Kind::Execute ? b.address : 0;
                stopHere(lock, s);
                if (at && c.load(t.h, Context::kControl) && c.ip() == at) { c.setFlags(c.flags() | kResume); c.store(t.h); }
                return DBG_CONTINUE;
            }
        if (stepping) {
            t.stepping = false;
            if (t.tracing) {
                if (planted.count(c.ip())) t.skip = c.ip();
                traceOn(id);
                return DBG_CONTINUE;
            }
            if (t.inside(c.ip())) { lineOn(id); return DBG_CONTINUE; }
            s.why = Why::Step;
            stopHere(lock, s);
            return DBG_CONTINUE;
        }
        return std::exchange(t.stray, false) || lifted ? DBG_CONTINUE : DBG_EXCEPTION_NOT_HANDLED;
    }

    void ended() {
        process = nullptr;
        tasks.clear();
        modules.clear();
        exports.clear();
        planted.clear();
        removed.clear();
        temps.clear();
        owed.clear();
        lift = {};
        command.reset();
        wantPause = wantKill = wantDetach = false;
        chosen = 0;
        state = State::None;
        for (Breakpoint& b : points) b.address = 0;
        ++changes;
        ready.notify_all();
    }

    void leave(std::unique_lock<std::mutex>& lock) {
        std::vector<u32> held;
        for (auto& [id, t] : tasks) {
            if (SuspendThread(t.h) == (DWORD)-1) continue;
            held.push_back(id);
            Context c;
            c.wide = x64;
            if (c.load(t.h, Context::kControl) && planted.count(c.ip() - 1)) owed.insert(id);
        }
        disarm();
        for (u32 id : held) if (const auto t = tasks.find(id); t != tasks.end()) ResumeThread(t->second.h);
        const ULONGLONG last = GetTickCount64() + 1000;
        int quiet = 0;
        for (DEBUG_EVENT ev{}; quiet < 3 || (!owed.empty() && GetTickCount64() < last);) {
            if (!WaitForDebugEvent(&ev, 1)) { ++quiet; continue; }
            quiet = 0;
            if (ev.dwDebugEventCode == EXCEPTION_DEBUG_EVENT || ev.dwDebugEventCode == EXIT_THREAD_DEBUG_EVENT) owed.erase(ev.dwThreadId);
            DWORD answer = DBG_CONTINUE;
            if (ev.dwDebugEventCode == EXCEPTION_DEBUG_EVENT) {
                const auto& r = ev.u.Exception.ExceptionRecord;
                const u64 at = (u64)(uintptr_t)r.ExceptionAddress;
                const auto t = tasks.find(ev.dwThreadId);
                const bool brk = r.ExceptionCode == kBreak || r.ExceptionCode == kBreak32;
                if (brk && removed.count(at) && t != tasks.end()) moveIp(t->second, at);
                else if (!brk && r.ExceptionCode != kStep && r.ExceptionCode != kStep32) answer = DBG_EXCEPTION_NOT_HANDLED;
            } else {
                const bool over = ev.dwDebugEventCode == EXIT_PROCESS_DEBUG_EVENT;
                answer = handle(ev, lock);
                if (over) { ContinueDebugEvent(ev.dwProcessId, ev.dwThreadId, answer); ended(); return; }
            }
            ContinueDebugEvent(ev.dwProcessId, ev.dwThreadId, answer);
        }
        DebugSetProcessKillOnExit(FALSE);
        if (DebugActiveProcessStop(pid)) note("Detached, the program keeps running");
        else note("Can't detach: " + systemText(GetLastError()));
        ended();
    }

    void run(Launch what) {
        {
            std::string err;
            PROCESS_INFORMATION made{};
            bool ok;
            if (what.process) {
                allowDebugging();
                const Handle h(OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, what.process));
                if (!h.h) err = GetLastError() == ERROR_INVALID_PARAMETER ? "This program isn't running anymore" : systemText(GetLastError());
                else if (!canDebug(bitsOf(h.h) == 64)) err = "This is a 64-bit program, use the 64-bit version of Velocity Dism for it";
                ok = err.empty() && DebugActiveProcess(what.process);
                if (!ok && err.empty()) err = GetLastError() == ERROR_ACCESS_DENIED ? "Windows doesn't allow it. Start Velocity Dism as administrator, or the program is protected" : systemText(GetLastError());
                if (ok) DebugSetProcessKillOnExit(FALSE);
            } else {
                std::wstring line = L"\"" + what.path + L"\"" + (what.arguments.empty() ? L"" : L" " + what.arguments);
                std::wstring folder = what.folder;
                if (folder.empty()) if (const size_t cut = what.path.find_last_of(L"\\/"); cut != std::wstring::npos) folder = what.path.substr(0, cut + 1);
                STARTUPINFOW si{};
                si.cb = sizeof si;
                ok = CreateProcessW(what.path.c_str(), line.data(), nullptr, nullptr, FALSE, DEBUG_ONLY_THIS_PROCESS, nullptr, folder.empty() ? nullptr : folder.c_str(), &si, &made);
                if (!ok) {
                    const DWORD e = GetLastError();
                    err = e == ERROR_ELEVATION_REQUIRED ? "This program needs administrator rights. Start Velocity Dism as administrator" : systemText(e);
                } else {
                    if (!canDebug(bitsOf(made.hProcess) == 64)) {
                        err = "This is a 64-bit program, use the 64-bit version of Velocity Dism for it";
                        TerminateProcess(made.hProcess, 1);
                        ok = false;
                    }
                    CloseHandle(made.hThread);
                    CloseHandle(made.hProcess);
                }
            }
            std::unique_lock<std::mutex> lock(mutex);
            began = {true, err};
            if (ok) state = State::Running;
            ++changes;
            ready.notify_all();
            if (!ok) return;
        }
        while (true) {
            DEBUG_EVENT ev{};
            if (WaitForDebugEvent(&ev, 10)) {
                const bool over = ev.dwDebugEventCode == EXIT_PROCESS_DEBUG_EVENT;
                std::unique_lock<std::mutex> lock(mutex);
                const DWORD answer = handle(ev, lock);
                lock.unlock();
                ContinueDebugEvent(ev.dwProcessId, ev.dwThreadId, answer);
                lock.lock();
                if (over) { ended(); return; }
            }
            std::unique_lock<std::mutex> lock(mutex);
            if (!process) continue;
            if (wantKill) { TerminateProcess(process, 1); continue; }
            if (lift.thread && !lift.held.empty()) continue;
            if (wantDetach) { leave(lock); return; }
            if (wantPause) pauseHere(lock);
        }
    }
};

Debugger::Debugger() : d(std::make_unique<Impl>()) {}

Debugger::~Debugger() {
    if (attached()) detach(); else kill();
    if (d->worker.joinable()) d->worker.join();
}

bool Debugger::start(const Launch& what, std::string& err) {
    if (state() != State::None) { err = "A program is being debugged already"; return false; }
    if (d->worker.joinable()) d->worker.join();
    std::unique_lock<std::mutex> lock(d->mutex);
    d->identity = what.program;
    d->isAttached = what.process != 0;
    d->exit.reset();
    d->stop = {};
    d->stops = 0;
    d->began = {};
    d->worker = std::thread([this, what] { d->run(what); });
    d->ready.wait(lock, [&] { return d->began.done; });
    err = d->began.err;
    return err.empty();
}

void Debugger::go(Go how, u32 thread, Ranges line) {
    std::lock_guard<std::mutex> lock(d->mutex);
    if (d->state != State::Stopped || d->busy()) return;
    d->command = Impl::Command{how, thread, 0, std::move(line)};
    ++d->changes;
    d->wake.notify_all();
}

void Debugger::runTo(u64 address) {
    std::lock_guard<std::mutex> lock(d->mutex);
    if (d->state != State::Stopped || d->busy()) return;
    d->command = Impl::Command{Go::Continue, 0, address, {}};
    ++d->changes;
    d->wake.notify_all();
}

void Debugger::pause() {
    std::lock_guard<std::mutex> lock(d->mutex);
    if (d->state == State::Running || (d->state == State::Stopped && d->command)) d->wantPause = true;
}

void Debugger::detach() {
    std::lock_guard<std::mutex> lock(d->mutex);
    if (d->state == State::None) return;
    d->wantDetach = true;
    ++d->changes;
    d->wake.notify_all();
}

void Debugger::kill() {
    std::lock_guard<std::mutex> lock(d->mutex);
    if (d->state == State::None) return;
    d->wantKill = true;
    ++d->changes;
    d->wake.notify_all();
}

State Debugger::state() const { std::lock_guard<std::mutex> lock(d->mutex); return d->state == State::Stopped && d->busy() ? State::Running : d->state; }
u64   Debugger::changes() const { std::lock_guard<std::mutex> lock(d->mutex); return d->changes; }
bool  Debugger::attached() const { std::lock_guard<std::mutex> lock(d->mutex); return d->isAttached; }
bool  Debugger::x64() const { std::lock_guard<std::mutex> lock(d->mutex); return d->x64; }
u32   Debugger::process() const { std::lock_guard<std::mutex> lock(d->mutex); return d->state == State::None ? 0 : d->pid; }
Stop  Debugger::stop() const { std::lock_guard<std::mutex> lock(d->mutex); return d->stop; }
std::optional<u32> Debugger::exitCode() const { std::lock_guard<std::mutex> lock(d->mutex); return d->exit; }

void Debugger::setOptions(const Options& o) { std::lock_guard<std::mutex> lock(d->mutex); d->options = o; }
Options Debugger::options() const { std::lock_guard<std::mutex> lock(d->mutex); return d->options; }

std::vector<Thread> Debugger::threads() const {
    std::lock_guard<std::mutex> lock(d->mutex);
    std::vector<Thread> out;
    for (const auto& [id, t] : d->tasks) {
        Thread x{id, t.start, t.block, 0, t.name, id == d->mainThread, d->state == State::Stopped && id == d->stop.thread};
        if (x.name.empty()) x.name = utf8(threadLabel(t.h));
        Context c;
        c.wide = d->x64;
        if (d->state == State::Stopped && c.load(t.h, Context::kControl)) x.ip = c.ip();
        out.push_back(std::move(x));
    }
    return out;
}

std::vector<Module> Debugger::modules() const { std::lock_guard<std::mutex> lock(d->mutex); return d->modules; }

std::optional<Module> Debugger::program() const {
    std::lock_guard<std::mutex> lock(d->mutex);
    const Module* m = d->programModule();
    return m ? std::optional<Module>(*m) : std::nullopt;
}

void Debugger::setProgram(u64 base) {
    std::lock_guard<std::mutex> lock(d->mutex);
    d->chosen = base;
    d->pickProgram();
}

void Debugger::setIdentity(const Identity& program) {
    std::lock_guard<std::mutex> lock(d->mutex);
    d->identity = program;
    d->chosen = 0;
    if (d->process) d->pickProgram();
}

std::optional<Registers> Debugger::registers(u32 thread) const {
    std::lock_guard<std::mutex> lock(d->mutex);
    return d->state == State::Stopped && !d->busy() ? d->registersOf(thread) : std::nullopt;
}

bool Debugger::setRegister(u32 thread, int index, u64 value, std::string& err) {
    std::lock_guard<std::mutex> lock(d->mutex);
    const auto t = d->tasks.find(thread);
    if (d->state != State::Stopped || d->busy() || t == d->tasks.end()) { err = "The program has to be stopped for that"; return false; }
    if (!d->x64 && ((index < 16 && index > 7) || value > 0xFFFFFFFFull)) { err = "That doesn't fit into a 32-bit register"; return false; }
    Context c;
    c.wide = d->x64;
    bool ok = index >= 0 && index <= kFlags && c.load(t->second.h, Context::kControl | Context::kInteger);
    if (ok) {
        if (index == kIp) c.setIp(value);
        else if (index == kFlags) c.setFlags((u32)value & ~kTrap);
#ifdef _WIN64
        else if (d->x64) (&c.big.Rax)[index] = value;
#endif
        else {
            DWORD* const all[8] = {&c.small.Eax, &c.small.Ecx, &c.small.Edx, &c.small.Ebx, &c.small.Esp, &c.small.Ebp, &c.small.Esi, &c.small.Edi};
            *all[index] = (DWORD)value;
        }
        ok = c.store(t->second.h);
    }
    if (!ok) { err = "Can't change it: " + systemText(GetLastError()); return false; }
    if (index == kIp && thread == d->stop.thread) d->stop.address = value;
    ++d->changes;
    return true;
}

size_t Debugger::read(u64 at, void* out, size_t n) const {
    std::lock_guard<std::mutex> lock(d->mutex);
    return d->read(at, out, n);
}

bool Debugger::write(u64 at, const void* from, size_t n, std::string& err) {
    std::lock_guard<std::mutex> lock(d->mutex);
    if (!d->process) { err = "Nothing is being debugged"; return false; }
    std::vector<u8> data((const u8*)from, (const u8*)from + n);
    std::vector<std::pair<u64, u8>> under;
    for (auto it = d->planted.lower_bound(at); it != d->planted.end() && it->first < at + n; ++it) {
        under.push_back({it->first, data[(size_t)(it->first - at)]});
        if (!d->lift.thread || d->lift.address != it->first) data[(size_t)(it->first - at)] = 0xCC;
    }
    if (!d->rawWrite(at, data.data(), n)) { err = "Can't write there: " + systemText(GetLastError()); return false; }
    for (const auto& [where, byte] : under) d->planted[where] = byte;
    ++d->changes;
    return true;
}

std::vector<Frame> Debugger::stack(u32 thread, size_t most) const {
    std::lock_guard<std::mutex> lock(d->mutex);
    const auto r = d->state == State::Stopped && !d->busy() ? d->registersOf(thread) : std::nullopt;
    return r ? walk(d->reader(), d->modules, *r, most) : std::vector<Frame>{};
}

std::string Debugger::nameOf(u64 address) const {
    std::lock_guard<std::mutex> lock(d->mutex);
    const Module* m = moduleAt(d->modules, address);
    if (!m) return {};
    auto it = d->exports.find(m->base);
    if (it == d->exports.end()) {
        Headers h;
        it = d->exports.emplace(m->base, readHeaders(d->reader(), m->base, h) ? readExports(d->reader(), m->base, h) : Names{}).first;
    }
    const std::string file = m->name.substr(0, m->name.find_last_of('.'));
    const u32 rva = (u32)(address - m->base);
    auto e = std::upper_bound(it->second.begin(), it->second.end(), rva, [](u32 v, const auto& x) { return v < x.first; });
    if (e == it->second.begin()) return file + "+" + hex(rva);
    --e;
    while (e != it->second.begin() && std::prev(e)->first == e->first) --e;
    return file + "!" + e->second + (e->first == rva ? "" : "+" + hex(rva - e->first));
}

std::optional<Place> Debugger::placeOf(u64 address) const {
    std::lock_guard<std::mutex> lock(d->mutex);
    const Module* m = moduleAt(d->modules, address);
    if (!d->process) return std::nullopt;
    return m ? Place{m->program ? "" : m->name, address - m->base} : Place{"*", address};
}

int Debugger::add(const Place& at, Kind kind, int size, std::string& err) {
    std::lock_guard<std::mutex> lock(d->mutex);
    if (kind == Kind::Code || kind == Kind::Execute) size = 1;
    if (size != 1 && size != 2 && size != 4 && size != 8) { err = "The size has to be 1, 2, 4 or 8 bytes"; return 0; }
    if (at.rva & (u64)(size - 1)) { err = "An address for " + std::to_string(size) + " bytes has to be a multiple of " + std::to_string(size); return 0; }
    if (kind != Kind::Code) {
        size_t used = 0;
        for (const Breakpoint& b : d->points) used += b.enabled && b.kind != Kind::Code;
        if (used >= 4) { err = "The processor has only 4 hardware breakpoints, remove or disable one first"; return 0; }
    }
    for (Breakpoint& b : d->points)
        if (b.at == at && b.kind == kind && b.size == size) { b.enabled = true; d->resolve(); return b.id; }
    Breakpoint b;
    b.id = d->nextId++;
    b.at = at;
    b.kind = kind;
    b.size = size;
    d->points.push_back(b);
    d->resolve();
    return b.id;
}

void Debugger::remove(int id) {
    std::lock_guard<std::mutex> lock(d->mutex);
    std::erase_if(d->points, [&](const Breakpoint& b) { return b.id == id; });
    d->resolve();
}

void Debugger::enable(int id, bool on) {
    std::lock_guard<std::mutex> lock(d->mutex);
    for (Breakpoint& b : d->points) if (b.id == id) b.enabled = on;
    d->resolve();
}

void Debugger::setBreakpoints(std::vector<Breakpoint> all) {
    std::lock_guard<std::mutex> lock(d->mutex);
    for (Breakpoint& b : all) { b.id = d->nextId++; b.address = 0; b.problem.clear(); }
    d->points = std::move(all);
    d->resolve();
}

std::vector<Breakpoint> Debugger::breakpoints() const { std::lock_guard<std::mutex> lock(d->mutex); return d->points; }

std::vector<std::string> Debugger::log(size_t from) const {
    std::lock_guard<std::mutex> lock(d->mutex);
    from = from > d->dropped ? from - d->dropped : 0;
    return from < d->lines.size() ? std::vector<std::string>(d->lines.begin() + from, d->lines.end()) : std::vector<std::string>{};
}
size_t Debugger::logged() const { std::lock_guard<std::mutex> lock(d->mutex); return d->dropped + d->lines.size(); }
void   Debugger::clearLog() { std::lock_guard<std::mutex> lock(d->mutex); d->dropped += d->lines.size(); d->lines.clear(); ++d->changes; }

}
