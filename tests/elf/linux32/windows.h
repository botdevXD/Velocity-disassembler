#pragma once
#include "string.h"
struct Module { unsigned char* base; };
typedef Module* HMODULE;
extern "C" HMODULE openLibrary(const char* path);
extern "C" void* findSymbol(HMODULE m, const char* name);
extern "C" void* g_jump[5];
#define LoadLibraryA openLibrary
#define GetProcAddress findSymbol
#define EXCEPTION_EXECUTE_HANDLER 1
#undef __try
#undef __except
#define __try if (!__builtin_setjmp(g_jump))
#define __except(x) else
#define LOADED(m) ((m)->base)
