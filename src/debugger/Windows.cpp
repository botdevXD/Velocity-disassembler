#include "debugger/Core.h"
#include <winsock2.h>
#include <windows.h>
#include <tlhelp32.h>
#include <algorithm>
#include <cstdio>
#include <cstring>

namespace velocity_dism::debugger {

namespace {

constexpr DWORD kBreak = 0x80000003, kBreak32 = 0x4000001F, kStep = 0x80000004, kStep32 = 0x4000001E;
constexpr DWORD kCppThrow = 0xE06D7363, kThreadName = 0x406D1388, kPrint = 0x40010006, kPrintWide = 0x4001000A, kReplyLater = 0x40010001;

std::string utf8(const std::wstring& w) {
    const int n = WideCharToMultiByte(CP_UTF8, 0, w.c_str(), (int)w.size(), nullptr, 0, nullptr, nullptr);
    std::string s((size_t)std::max(n, 0), '\0');
    WideCharToMultiByte(CP_UTF8, 0, w.c_str(), (int)w.size(), s.data(), n, nullptr, nullptr);
    return s;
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

namespace {

using Lock = Debugger::Impl::Lock;

struct Windows : Debugger::Impl {
    struct Lift { u32 thread = 0; u64 address = 0; std::vector<u32> held; };

    HANDLE        process = nullptr;
    std::set<u32> owed;
    Lift          lift;
    int           systemBreaks = 0;

    size_t rawRead(u64 at, void* out, size_t n) const override {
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

    bool rawWrite(u64 at, const void* from, size_t n) override {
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

    std::string lastError() const override { return systemText(GetLastError()); }

    bool lifted(u64 at) const override { return lift.thread && lift.address == at; }

    bool same(const Module& m) const override {
        Headers h;
        return readHeaders(reader(), m.base, h) && h.stamp == identity.stamp && h.size == identity.size;
    }

    Names namesOf(const Module& m) const override {
        Headers h;
        return readHeaders(reader(), m.base, h) ? readExports(reader(), m.base, h) : Names{};
    }

    std::vector<Frame>   frames(const Registers& now, size_t most) const override { return walk(reader(), modules, now, most); }
    std::optional<Frame> caller(const Registers& now) const override { return callerOf(reader(), modules, now); }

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

    void arm(const std::vector<Breakpoint*>& all) override {
        for (auto& [id, t] : tasks) {
            const bool hold = state == State::Running && SuspendThread(t.h) != (DWORD)-1;
            armThread(t.h, all);
            if (hold) ResumeThread(t.h);
        }
    }

    bool setTrap(Task& t, bool on) {
        Context c;
        c.wide = x64;
        if (!c.load(t.h, Context::kControl)) return false;
        c.setFlags(on ? c.flags() | kTrap : c.flags() & ~kTrap);
        return c.store(t.h);
    }

    Spot spot(u32 id) override {
        Context c;
        c.wide = x64;
        const auto t = tasks.find(id);
        return t != tasks.end() && c.load(t->second.h, Context::kControl) ? Spot{c.ip(), c.sp()} : Spot{};
    }

    void beginStep(u32, Task& t) override { t.stray = false; setTrap(t, true); }
    void cancelStep(u32, Task& t) override { setTrap(t, false); t.stray = t.stepping; }

    void passOver(u32 id) override {
        Context c;
        c.wide = x64;
        const auto t = tasks.find(id);
        if (t == tasks.end() || !c.load(t->second.h, Context::kControl)) return;
        c.setFlags(c.flags() | kResume);
        c.store(t->second.h);
    }

    void idle(Lock& lock) override { wake.wait(lock, [&] { return busy(); }); }
    void finish() override { TerminateProcess(process, 1); }

    void beginLift(u32 id, u64 address) {
        Task& t = tasks[id];
        const auto it = planted.find(address);
        if (it == planted.end()) return;
        rawWrite(address, &it->second, 1);
        lift = {id, address, {}};
        disasm::Instruction insn;
        const bool known = instructionAt(address, insn);
        t.pushed = known && pushesFlags(insn);
        if (known && !leavesProgram(insn))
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

    std::optional<Registers> registersOf(u32 id) override {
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

    bool change(u32 id, int index, u64 value, std::string&) override {
        Context c;
        c.wide = x64;
        const HANDLE h = tasks[id].h;
        if (!c.load(h, Context::kControl | Context::kInteger)) return false;
        if (index == kIp) c.setIp(value);
        else if (index == kFlags) c.setFlags((u32)value & ~kTrap);
#ifdef _WIN64
        else if (x64) (&c.big.Rax)[index] = value;
#endif
        else {
            DWORD* const all[8] = {&c.small.Eax, &c.small.Ecx, &c.small.Edx, &c.small.Ebx, &c.small.Esp, &c.small.Ebp, &c.small.Esi, &c.small.Edi};
            *all[index] = (DWORD)value;
        }
        return c.store(h);
    }

    std::vector<Thread> threadsNow() override {
        std::vector<Thread> out;
        for (const auto& [id, t] : tasks) {
            Thread x{id, t.start, t.block, 0, t.name, id == mainThread, state == State::Stopped && id == stop.thread};
            if (x.name.empty()) x.name = utf8(threadLabel(t.h));
            if (state == State::Stopped) x.ip = spot(id).ip;
            out.push_back(std::move(x));
        }
        return out;
    }

    void pauseHere(Lock& lock) {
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

    DWORD handle(const DEBUG_EVENT& ev, Lock& lock) {
        switch (ev.dwDebugEventCode) {
            case CREATE_PROCESS_DEBUG_EVENT: {
                const auto& i = ev.u.CreateProcessInfo;
                process = i.hProcess;
                live = true;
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

    DWORD exception(u32 id, const EXCEPTION_RECORD& r, bool first, Lock& lock) {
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

    bool wasOurs(u64 at) const {
        u8 now = 0;
        return removed.count(at) && rawRead(at, &now, 1) == 1 && now != 0xCC;
    }

    DWORD breakAt(u32 id, Task& t, u64 at, Stop& s, Lock& lock) {
        if (lift.thread && lift.thread != id && lift.address == at) { moveIp(t, at); return DBG_CONTINUE; }
        if (planted.count(at) && lift.thread != id) {
            moveIp(t, at);
            if (t.skip == at) { beginLift(id, at); return DBG_CONTINUE; }
            if (arrived(id, t, at, s, lock)) return DBG_CONTINUE;
            t.skip = at;
            beginLift(id, at);
            return DBG_CONTINUE;
        }
        if (wasOurs(at)) { moveIp(t, at); if (t.stepping) setTrap(t, true); return DBG_CONTINUE; }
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

    DWORD stepped(u32 id, Task& t, Stop& s, Lock& lock) {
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
        unpush(t, c.sp());
        if (watched(id, six, s, lock) || stepDone(id, t, s, lock)) return DBG_CONTINUE;
        return std::exchange(t.stray, false) || lifted ? DBG_CONTINUE : DBG_EXCEPTION_NOT_HANDLED;
    }

    void closed() {
        process = nullptr;
        owed.clear();
        lift = {};
        ended();
    }

    void leave(Lock& lock) {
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
        const ULONGLONG from = GetTickCount64();
        const auto within = [&](ULONGLONG ms) { return GetTickCount64() - from < ms; };
        int quiet = 0;
        for (DEBUG_EVENT ev{}; (quiet < 3 && within(200)) || (!owed.empty() && within(1000));) {
            if (!WaitForDebugEvent(&ev, 1)) { ++quiet; continue; }
            quiet = 0;
            if (ev.dwDebugEventCode == EXCEPTION_DEBUG_EVENT || ev.dwDebugEventCode == EXIT_THREAD_DEBUG_EVENT) owed.erase(ev.dwThreadId);
            DWORD answer = DBG_CONTINUE;
            if (ev.dwDebugEventCode == EXCEPTION_DEBUG_EVENT) {
                const auto& r = ev.u.Exception.ExceptionRecord;
                const u64 at = (u64)(uintptr_t)r.ExceptionAddress;
                const auto t = tasks.find(ev.dwThreadId);
                const bool brk = r.ExceptionCode == kBreak || r.ExceptionCode == kBreak32;
                if (brk && wasOurs(at) && t != tasks.end()) moveIp(t->second, at);
                else if (!brk && r.ExceptionCode != kStep && r.ExceptionCode != kStep32) answer = DBG_EXCEPTION_NOT_HANDLED;
            } else {
                const bool over = ev.dwDebugEventCode == EXIT_PROCESS_DEBUG_EVENT;
                answer = handle(ev, lock);
                if (over) { ContinueDebugEvent(ev.dwProcessId, ev.dwThreadId, answer); closed(); return; }
            }
            ContinueDebugEvent(ev.dwProcessId, ev.dwThreadId, answer);
        }
        DebugSetProcessKillOnExit(FALSE);
        if (DebugActiveProcessStop(pid)) note("Detached, the program keeps running");
        else note("Can't detach: " + systemText(GetLastError()));
        closed();
    }

    void run(Launch what) override {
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
                if (over) { closed(); return; }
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

}

std::unique_ptr<Debugger::Impl> Debugger::Impl::create() { return std::make_unique<Windows>(); }

}
