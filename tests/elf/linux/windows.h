#pragma once
#include <cmath>
#include <cstdio>
#include <cstring>
#include <dlfcn.h>
#include <initializer_list>
#include <new>
#include <link.h>
#include <setjmp.h>
#include <signal.h>
#include <string.h>
typedef struct link_map* HMODULE;
static sigjmp_buf g_jump;
static void onFault(int) { siglongjmp(g_jump, 1); }
static HMODULE LoadLibraryA(const char* path) {
    static char stack[65536];
    stack_t s{};
    s.ss_sp = stack;
    s.ss_size = sizeof stack;
    sigaltstack(&s, nullptr);
    struct sigaction a{};
    a.sa_handler = onFault;
    a.sa_flags = SA_ONSTACK | SA_NODEFER;
    for (int n : {SIGSEGV, SIGFPE, SIGBUS, SIGILL, SIGABRT}) sigaction(n, &a, nullptr);
    return (HMODULE)dlopen(path, RTLD_NOW);
}
static void* GetProcAddress(HMODULE m, const char* name) { return dlsym((void*)m, name); }
#undef __try
#undef __except
#define EXCEPTION_EXECUTE_HANDLER 1
#define __try if (!sigsetjmp(g_jump, 1))
#define __except(x) else
#define LOADED(m) ((unsigned char*)(m)->l_addr)
