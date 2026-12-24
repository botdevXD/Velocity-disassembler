#include <windows.h>
#include <cstdio>
#include <cstring>
#include "names.inc"

extern "C" {
unsigned char* g_delta;
int  g_which;
void* p_note; void* p_throw; void* p_touch; void* p_open; void* p_close; int* p_log; int* p_total;
struct Kept { EXCEPTION_RECORD r; unsigned char object[64]; };
static unsigned char    copy[256];
Kept kept_;

static const char* typeAt(const EXCEPTION_RECORD* r, int i) {
    const char* base = sizeof(void*) == 8 ? (const char*)r->ExceptionInformation[3] : nullptr;
    const auto at = [&](unsigned v) { return sizeof(void*) == 8 ? base + v : (const char*)(size_t)v; };
    const unsigned* info = (const unsigned*)r->ExceptionInformation[2];
    const unsigned* list = (const unsigned*)at(info[3]);
    if (i >= (int)list[0]) return nullptr;
    const unsigned* type = (const unsigned*)at(list[1 + i]);
    return at(type[1]) + 2 * sizeof(void*);
}

int seen(EXCEPTION_POINTERS* p, int n, const char** types, void** into, const int* sizes) {
    const EXCEPTION_RECORD* r = p->ExceptionRecord;
    const bool cpp = r->ExceptionCode == 0xE06D7363;
    if (!cpp) { g_which = 0; return 0; }
    kept_.r = *r;
    const unsigned char* object = (const unsigned char*)r->ExceptionInformation[1];
    if (object != copy) memcpy(copy, object, 64);
    memcpy(kept_.object, copy, 64);
    for (int i = 0; i < n; ++i) {
        bool hit = !types[i];
        for (int k = 0; !hit && typeAt(r, k); ++k) hit = !strcmp(typeAt(r, k), types[i]);
        if (!hit) continue;
        g_which = i + 1;
        if (into[i] && sizes[i] < 0) *(void**)into[i] = copy;
        else if (into[i]) memcpy(into[i], copy, sizes[i]);
        return 1;
    }
    return 0;
}
int part(int i) { return ((int*)copy)[i]; }
int anything(EXCEPTION_POINTERS* p, int thrown) {
    if (thrown && p->ExceptionRecord->ExceptionCode != 0xE06D7363) return 0;
    kept_.r = *p->ExceptionRecord;
    if (kept_.r.ExceptionCode == 0xE06D7363) memcpy(kept_.object, (const void*)kept_.r.ExceptionInformation[1], 64);
    return 1;
}
void keep(void* to) { memcpy(to, &kept_, sizeof kept_); }
void again(const void* from) {
    Kept k;
    memcpy(&k, from, sizeof k);
    if (k.r.ExceptionCode == 0xE06D7363) k.r.ExceptionInformation[1] = (ULONG_PTR)k.object;
    RaiseException(k.r.ExceptionCode, 0, k.r.NumberParameters, k.r.ExceptionInformation);
}
}

typedef int (*Test)(int, int*);
static int log1[4096], log2[4096];
static int run(Test f, int a, int* p, int& out, int* log, int* list = p_log, int* total = p_total) {
    int threw = 0;
    *total = 0;
    __try { out = f(a, p); } __except (EXCEPTION_EXECUTE_HANDLER) { threw = 1; out = 0; }
    memcpy(log, list, sizeof log1);
    return threw << 16 | *total;
}

int main(int argc, char** argv) {
    SetErrorMode(SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX);
    HMODULE dll = LoadLibraryA("subject.dll");
    if (!dll) return 9;
    g_delta = (unsigned char*)dll - kBase;
    p_note = (void*)GetProcAddress(dll, "x_note"); p_throw = (void*)GetProcAddress(dll, "x_throw"); p_touch = (void*)GetProcAddress(dll, "x_touch");
    p_open = (void*)GetProcAddress(dll, "x_open"); p_close = (void*)GetProcAddress(dll, "x_close");
    p_log = (int*)GetProcAddress(dll, "g_log"); p_total = (int*)GetProcAddress(dll, "g_count");
    const HMODULE plain = LoadLibraryA("plain.dll");
    int bad = 0;
    for (const Entry& e : kEntries) {
        if (argc > 1 && strcmp(argv[1], e.name)) continue;
        const Test org = (Test)GetProcAddress(dll, e.name);
        if (!e.f) { printf("  %-10s DOES NOT COMPILE\n", e.name); ++bad; continue; }
        bool ok = true;
        for (int a = -2; a < 9 && ok; ++a)
            for (int q = 0; q < 2 && ok; ++q) {
                int m1[8] = {5, 6, 7, 8, 9, 10, 11, 12}, m2[8], x = 0, y = 0;
                memcpy(m2, m1, sizeof m1);
                if (plain) {
                    const int s0 = run((Test)GetProcAddress(plain, e.name), a, q ? m2 : nullptr, y, log2, (int*)GetProcAddress(plain, "g_log"), (int*)GetProcAddress(plain, "g_count"));
                    const int s3 = run(org, a, q ? m1 : nullptr, x, log1);
                    const bool same = s0 == s3 && x == y && !memcmp(log1, log2, (s0 & 0xFFFF) * 4);
                    memcpy(m1, m2, sizeof m1);
                    if (!same) continue;
                }
                const int s1 = run(org, a, q ? m1 : nullptr, x, log1), s2 = run((Test)e.f, a, q ? m2 : nullptr, y, log2);
                const int n = s1 & 0xFFFF;
                ok = s1 == s2 && x == y && !memcmp(log1, log2, n * 4) && !memcmp(m1, m2, sizeof m1);
                if (!ok) {
                    printf("  %-10s WRONG for a = %d, p = %s: returns %d, want %d; steps", e.name, a, q ? "valid" : "null", y, x);
                    for (int i = 0; i < (s2 & 0xFFFF) && i < 80; ++i) printf(" %d", log2[i]);
                    printf(", want");
                    for (int i = 0; i < n && i < 80; ++i) printf(" %d", log1[i]);
                    printf("%s\n", (s1 ^ s2) >> 16 ? "; one of them lets it escape" : "");
                }
            }
        bad += !ok;
    }
    return bad != 0;
}
