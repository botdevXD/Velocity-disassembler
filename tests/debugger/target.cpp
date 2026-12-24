#ifdef _WIN32
#include <windows.h>
#include <intrin.h>
#elif !defined(BARE)
#include <csetjmp>
#include <csignal>
#include <dlfcn.h>
#include <pthread.h>
#include <spawn.h>
#include <sys/prctl.h>
#include <sys/time.h>
#include <sys/wait.h>
#include <unistd.h>
#endif
#ifndef BARE
#include <cstdio>
#include <cstdlib>
#include <cstring>
#endif

#ifdef _WIN32
#define T extern "C" __declspec(dllexport) __declspec(noinline)
#define V extern "C" __declspec(dllexport)
#ifndef FAST
#pragma optimize("", off)
#endif
#else
#define T extern "C" __attribute__((noinline, noclone, noipa, visibility("default")))
#define V __attribute__((visibility("default")))
#ifndef FAST
#pragma GCC optimize("O0")
#endif
static void InterlockedIncrement(volatile long* at) { __atomic_add_fetch(at, 1, __ATOMIC_SEQ_CST); }
#ifdef BARE
using size_t = decltype(sizeof 0);
extern "C" void* memset(void* to, int v, size_t n) { for (size_t i = 0; i < n; ++i) ((volatile char*)to)[i] = (char)v; return to; }
static int strcmp(const char* a, const char* b) { while (*a && *a == *b) ++a, ++b; return *a - *b; }
int main(int argc, char** argv);
extern "C" void begin(int* at) { __asm__ volatile("int $0x80" : : "a"(1), "b"(main(*at, (char**)(at + 1)))); __builtin_unreachable(); }
__asm__(".globl _start\n_start:\n\txor %ebp, %ebp\n\tmov %esp, %eax\n\tand $-16, %esp\n\tsub $12, %esp\n\tpush %eax\n\tcall begin\n\thlt");
#else
static void Sleep(int ms) { usleep((useconds_t)ms * 1000); }
#endif
#endif

#ifdef LIBRARY
T int late(int a) { return a * 2 + 1; }
#else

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
#ifdef _WIN32
T int copied(char* to) { __movsb((unsigned char*)to, (const unsigned char*)g_text, sizeof g_text); return to[4]; }
T int flagged() { return (int)(__readeflags() & 0x100); }
T int raising(int* p) {
    int r = 1;
    __try { *p = 5; r = 2; }
    __except (EXCEPTION_EXECUTE_HANDLER) { r = 3; }
    return r;
}
T int breaking() { __debugbreak(); return 9; }
#else
T int copied(char* to) {
    char* at = to;
    const char* from = g_text;
    size_t n = sizeof g_text;
    __asm__ volatile("rep movsb" : "+D"(at), "+S"(from), "+c"(n) : : "memory");
    return to[4];
}
T int flagged() {
    size_t flags = 0;
    __asm__ volatile("pushf\n\tpop %0" : "=r"(flags));
    return (int)(flags & 0x100);
}
#ifndef BARE
static sigjmp_buf g_back;
static void caught(int) { siglongjmp(g_back, 1); }
T int raising(int* p) {
    volatile int r = 1;
    signal(SIGSEGV, caught);
    if (!sigsetjmp(g_back, 1)) { *p = 5; r = 2; }
    else r = 3;
    signal(SIGSEGV, SIG_DFL);
    return r;
}
#endif
T int breaking() { __asm__ volatile("int3"); return 9; }
#endif
#ifdef __cpp_exceptions
T int throwing() { try { throw 5; } catch (int v) { return v * 2; } }
#else
T int throwing() { return 10; }
#endif
T void crash() { *(volatile int*)16 = 1; }
T int asked(int v) { InterlockedIncrement(&g_calls); return v & 1; }
T int asking(int a) { int r = 0; if (asked(a)) r = answer(); return r + 3; }
T void beat() { InterlockedIncrement(&g_beats); }

#ifdef _WIN32
static DWORD WINAPI hammer(void*) { int s = 0; for (int i = 0; i < 250; ++i) s = counted(s); return (DWORD)s; }
static DWORD WINAPI beats(void*) { while (!g_quit) { beat(); Sleep(1); } return 0; }
static DWORD WINAPI brief(void*) { beat(); return 0; }
static DWORD WINAPI churns(void*) {
    while (!g_quit) {
        const HANDLE h = CreateThread(nullptr, 0, brief, nullptr, 0, nullptr);
        if (h) { WaitForSingleObject(h, INFINITE); CloseHandle(h); }
    }
    return 0;
}
static void name(const wchar_t* s) {
    const auto set = (HRESULT(WINAPI*)(HANDLE, PCWSTR))GetProcAddress(GetModuleHandleW(L"kernelbase.dll"), "SetThreadDescription");
    if (set) set(GetCurrentThread(), s);
}
#elif !defined(BARE)
T void* hammer(void*) { int s = 0; for (int i = 0; i < 250; ++i) s = counted(s); return (void*)(size_t)s; }
T void* beats(void*) { while (!g_quit) { beat(); Sleep(1); } return nullptr; }
T void* brief(void*) { beat(); return nullptr; }
T void* churns(void*) {
    while (!g_quit) { pthread_t t; if (!pthread_create(&t, nullptr, brief, nullptr)) pthread_join(t, nullptr); }
    return nullptr;
}
T void* last(void*) { Sleep(50); exit(counted(65)); }
static void rings(int) { InterlockedIncrement(&g_beats); }
T int summed(int n) { volatile int s = 0; for (int i = 0; i < n; ++i) s = s + (i & 3); return s; }

static int onLinux(const char* what, char** argv) {
    int status = 0;
    char* const quiet[] = {(char*)"true", nullptr};
    char* const again[] = {argv[0], (char*)"plain", nullptr};
    if (!strcmp(what, "forks")) {
        int all = 0;
        for (int i = 0; i < 5; ++i) {
            const pid_t child = fork();
            if (!child) _exit(counted(i) + answer());
            waitpid(child, &status, 0);
            all += WIFEXITED(status) ? WEXITSTATUS(status) : 1000;
            counted(i);
        }
        return all;
    }
    if (!strcmp(what, "spawns")) {
        int good = 0;
        for (int i = 0; i < 3; ++i) {
            pid_t child = 0;
            counted(i);
            if (posix_spawnp(&child, "true", nullptr, nullptr, quiet, environ)) continue;
            waitpid(child, &status, 0);
            good += WIFEXITED(status) && !WEXITSTATUS(status);
            const pid_t other = vfork();
            if (!other) { counted(7); _exit(3); }
            waitpid(other, &status, 0);
            good += WIFEXITED(status) && WEXITSTATUS(status) == 3;
            counted(i);
        }
        return good + answer();
    }
    if (!strcmp(what, "execs")) { counted(1); execv(argv[0], again); return 1; }
    if (!strcmp(what, "loads")) {
        int s = 0;
        for (int i = 0; i < 2; ++i) {
            char path[4096];
            snprintf(path, sizeof path, "%s.so", argv[0]);
            void* const lib = dlopen(path, RTLD_NOW);
            const auto late = lib ? (int (*)(int))dlsym(lib, "late") : nullptr;
            s += late ? late(10 + i) : 1000;
            if (lib) dlclose(lib);
        }
        return s;
    }
    if (!strcmp(what, "rings")) {
        signal(SIGALRM, rings);
        const itimerval every{{0, 500}, {0, 500}};
        setitimer(ITIMER_REAL, &every, nullptr);
        int s = 0;
        for (int i = 0; i < 300; ++i) s += summed(40) == 60;
        while (g_beats < 20) pause();
        const itimerval none{};
        setitimer(ITIMER_REAL, &none, nullptr);
        return s == 300 ? 33 : 1;
    }
    if (!strcmp(what, "traps")) { raise(SIGTRAP); return answer(); }
    if (!strcmp(what, "talks")) {
        char b[100] = {};
        printf("your name? ");
        fflush(stdout);
        if (!fgets(b, sizeof b, stdin)) return 1;
        b[strcspn(b, "\n")] = 0;
        printf("\x1b[31mhello %s\x1b[0m\n", b);
        return (int)strlen(b);
    }
    if (!strcmp(what, "leaves")) {
        pthread_t t;
        pthread_create(&t, nullptr, last, nullptr);
        pthread_exit(nullptr);
    }
    if (!strcmp(what, "stops")) { raise(SIGSTOP); return answer(); }
    if (!strcmp(what, "ends")) { raise(SIGTERM); return answer(); }
    return -1;
}
#endif

int main(int argc, char** argv) {
    const char* what = argc > 1 ? argv[1] : "";
    if (!strcmp(what, "plain")) return outer(4) + fib(6) + answer();
    if (!strcmp(what, "values")) { for (int i = 1; i <= 5; ++i) setValue(i * 10); return getValue() + answer(); }
    if (!strcmp(what, "asks")) return asking(5) + asking(4);
    if (!strcmp(what, "copies")) { char b[64]; return copied(b) + flagged() * 1000; }
#ifndef BARE
    if (!strcmp(what, "raising")) return raising(nullptr) * 100 + throwing() + raising((int*)&g_value);
#endif
    if (!strcmp(what, "breaking")) return breaking();
#ifdef _WIN32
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
    if (!strcmp(what, "beats") || !strcmp(what, "churns")) {
        HANDLE all[3];
        for (HANDLE& h : all) h = CreateThread(nullptr, 0, *what == 'b' ? beats : churns, nullptr, 0, nullptr);
        const ULONGLONG to = GetTickCount64() + 60000;
        while (!g_quit && GetTickCount64() < to) Sleep(5);
        g_quit = 1;
        WaitForMultipleObjects(3, all, TRUE, INFINITE);
        return g_beats > 10 ? 55 : 1;
    }
#else
    if (!strcmp(what, "crash")) { crash(); return 1; }
#endif
#if !defined(_WIN32) && !defined(BARE)
    if (!strcmp(what, "hidden")) { prctl(PR_SET_DUMPABLE, 0); what = "beats"; }
    if (!strcmp(what, "says")) { printf("hello from the target\nand wide \xC3\xA4\n"); fflush(stdout); pthread_setname_np(pthread_self(), "the main one"); return answer(); }
    if (!strcmp(what, "hammer")) {
        pthread_t all[8];
        for (pthread_t& t : all) pthread_create(&t, nullptr, hammer, nullptr);
        int bad = 0;
        for (const pthread_t t : all) { void* r = nullptr; pthread_join(t, &r); bad |= (size_t)r != 250; }
        return bad || g_calls != 2000 ? 1 : 77;
    }
    if (!strcmp(what, "beats") || !strcmp(what, "churns")) {
        pthread_t all[3];
        for (pthread_t& t : all) pthread_create(&t, nullptr, *what == 'b' ? beats : churns, nullptr);
        for (int i = 0; i < 12000 && !g_quit; ++i) Sleep(5);
        g_quit = 1;
        for (const pthread_t t : all) pthread_join(t, nullptr);
        return g_beats > 10 ? 55 : 1;
    }
    if (const int r = onLinux(what, argv); r >= 0) return r;
#endif
    if (!strcmp(what, "arguments")) return argc == 4 && !strcmp(argv[2], "a b") && !strcmp(argv[3], "c") ? 44 : 1;
    return answer();
}
#endif
