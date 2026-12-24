#include <windows.h>
#include <intrin.h>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#define T extern "C" __declspec(dllexport) __declspec(noinline)
#define V extern "C" __declspec(dllexport)
#ifndef FAST
#pragma optimize("", off)
#endif

V volatile int  g_value = 0;
V volatile long g_calls = 0;
V volatile long g_beats = 0;
V volatile long g_quit = 0;
V char g_text[64] = "the text of the target";

T int leaf(int a, int b) { volatile int x = a * 3; x += b; return x ^ 0x55; }
T int middle(int a) { char room[300]; memset(room, a, sizeof room); return leaf(a, room[7]) + 1; }
T int outer(int a) { int s = 0; for (int i = 0; i < 3; ++i) s += middle(a + i); return s; }
T int fib(int n) { return n < 2 ? n : fib(n - 1) + fib(n - 2); }
T int counted(int a) { InterlockedIncrement(&g_calls); return a + 1; }
T void setValue(int v) { g_value = v; }
T int getValue() { return g_value; }
T int answer() { return 7; }
T int copied(char* to) { __movsb((unsigned char*)to, (const unsigned char*)g_text, sizeof g_text); return to[4]; }
T int flagged() { return (int)(__readeflags() & 0x100); }
T int raising(int* p) {
    int r = 1;
    __try { *p = 5; r = 2; }
    __except (EXCEPTION_EXECUTE_HANDLER) { r = 3; }
    return r;
}
T int throwing() { try { throw 5; } catch (int v) { return v * 2; } }
T int breaking() { __debugbreak(); return 9; }
T void crash() { *(volatile int*)16 = 1; }
T int asked(int v) { InterlockedIncrement(&g_calls); return v & 1; }
T int asking(int a) { int r = 0; if (asked(a)) r = answer(); return r + 3; }
T void beat() { InterlockedIncrement(&g_beats); }

static DWORD WINAPI hammer(void*) { int s = 0; for (int i = 0; i < 250; ++i) s = counted(s); return (DWORD)s; }
static DWORD WINAPI beats(void*) { while (!g_quit) { beat(); Sleep(1); } return 0; }
static void name(const wchar_t* s) {
    const auto set = (HRESULT(WINAPI*)(HANDLE, PCWSTR))GetProcAddress(GetModuleHandleW(L"kernelbase.dll"), "SetThreadDescription");
    if (set) set(GetCurrentThread(), s);
}

int main(int argc, char** argv) {
    const char* what = argc > 1 ? argv[1] : "";
    if (!strcmp(what, "plain")) return outer(4) + fib(6) + answer();
    if (!strcmp(what, "values")) { for (int i = 1; i <= 5; ++i) setValue(i * 10); return getValue() + answer(); }
    if (!strcmp(what, "asks")) return asking(5) + asking(4);
    if (!strcmp(what, "copies")) { char b[64]; return copied(b) + flagged() * 1000; }
    if (!strcmp(what, "raising")) return raising(nullptr) * 100 + throwing() + raising((int*)&g_value);
    if (!strcmp(what, "breaking")) return breaking();
    if (!strcmp(what, "crash")) { SetErrorMode(SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX); crash(); return 1; }
    if (!strcmp(what, "says")) { OutputDebugStringA("hello from the target\n"); OutputDebugStringW(L"and wide \x00e4"); name(L"the main one"); return answer(); }
    if (!strcmp(what, "hammer")) {
        HANDLE all[8];
        for (HANDLE& h : all) h = CreateThread(nullptr, 0, hammer, nullptr, 0, nullptr);
        WaitForMultipleObjects(8, all, TRUE, INFINITE);
        int bad = g_calls != 2000;
        for (HANDLE h : all) { DWORD r = 0; GetExitCodeThread(h, &r); bad |= r != 250; }
        return bad ? 1 : 77;
    }
    if (!strcmp(what, "beats")) {
        HANDLE all[3];
        for (HANDLE& h : all) h = CreateThread(nullptr, 0, beats, nullptr, 0, nullptr);
        const ULONGLONG to = GetTickCount64() + 60000;
        while (!g_quit && GetTickCount64() < to) Sleep(5);
        g_quit = 1;
        WaitForMultipleObjects(3, all, TRUE, INFINITE);
        return g_beats > 10 ? 55 : 1;
    }
    if (!strcmp(what, "arguments")) return argc == 4 && !strcmp(argv[2], "a b") && !strcmp(argv[3], "c") ? 44 : 1;
    return answer();
}
