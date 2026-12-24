#include <windows.h>
#include <cstdio>
#include <cstring>
#include <cmath>
#include "names.inc"
typedef unsigned char u8; typedef unsigned short u16; typedef unsigned int u32; typedef unsigned long long u64; typedef long long i64;
static u64 seed = 0x9E3779B97F4A7C15ull;
static u32 rnd() { seed ^= seed << 13; seed ^= seed >> 7; seed ^= seed << 17; return (u32)(seed >> 16); }
static int pick(int n) { return (int)(rnd() % (u32)n); }
static int any() { switch (rnd() % 6) { case 0: return pick(20) - 10; case 1: return (int)0x80000000; case 2: return 0x7FFFFFFF; case 3: return pick(70000) - 35000; default: return (int)rnd(); } }
static i64 any64() { return rnd() % 3 ? (i64)((u64)rnd() << 32 | rnd()) : any(); }
#if defined(LOADED) && defined(__x86_64__)
typedef double Two8;
#else
typedef u64 Two8;
#endif
#if defined(LOADED) && !defined(__x86_64__)
static const int kSane = 3;
#else
static const int kSane = 0;
#endif
struct Mem { alignas(16) u8 b[1024]; };
static Mem A, B, base;
static void fill(int mode) {
    for (auto& x : base.b) x = (u8)rnd();
    if (mode == 1) { static const char k[] = " \t0123456789+-#abz\n XY"; for (int i = 0; i < 1024; ++i) base.b[i] = k[pick(sizeof k - 1)]; int n = pick(60); base.b[n] = 0; base.b[600 + pick(20)] = 0; base.b[1023] = 0; if (pick(2)) { memcpy(base.b + 512, base.b, 100); } }
    if (mode == 2) { int v = -1000; for (int i = 0; i < 256; ++i) { v += pick(9); memcpy(base.b + i * 4, &v, 4); } }
    if (mode == 3) for (int i = 0; i < 128; ++i) { double d = (pick(20000) - 10000) / 16.0; memcpy(base.b + i * 8, &d, 8); }
    if (mode == 4) for (int i = 0; i < 256; ++i) { float f = (pick(20000) - 10000) / 16.f; memcpy(base.b + i * 4, &f, 4); }
    A = B = base;
}
#if defined(_M_X64) || defined(__x86_64__)
#include <emmintrin.h>
extern "C" {
long long _RAX, _RBX, _RCX, _RDX, _RSI, _RDI, _RBP, _R8, _R9, _R10, _R11, _R12, _R13, _R14, _R15;
__m128i _XMM0, _XMM1, _XMM2, _XMM3, _XMM4, _XMM5, _XMM6, _XMM7, _XMM8, _XMM9, _XMM10, _XMM11, _XMM12, _XMM13, _XMM14, _XMM15;
}
#endif
static int digit(int c) { return c >= '0' && c <= '9'; }
static HMODULE dll;
static const int kBody = sizeof(void*) == 8 ? 136 : 120;
static int bad = 0, ran = 0;
template <class F> static bool same(const F& a, const F& b) { return !memcmp(&a, &b, sizeof a) || (a != a && b != b); }
template <class R, class... P> struct Fn { typedef R (*type)(P...); };
template <class R, class Call> static void test(const char* name, void* dec, int mode, Call call) {
    void* org = (void*)GetProcAddress(dll, name);
    if (org && !dec) return;
    if (!org) { printf("  %-10s MISSING\n", name); ++bad; return; }
    ++ran;
    int fails = 0;
    for (int i = 0; i < 4000 && fails < 1; ++i) {
        fill(mode);
        const u64 s = seed;
        R x = call(org, A.b), y;
        const u64 after = seed;
        seed = s;
        __try { y = call(dec, B.b); }
        __except (EXCEPTION_EXECUTE_HANDLER) { printf("  %-10s CRASH on run %d\n", name, i); ++fails; break; }
        seed = after;
        if (!same(x, y)) { printf("  %-10s WRONG RESULT on run %d: %.17g, want %.17g\n", name, i, (double)y, (double)x); ++fails; }
        else if (memcmp(A.b, B.b, sizeof A.b)) { printf("  %-10s WRONG MEMORY on run %d\n", name, i); ++fails; }
    }
    if (fails) ++bad;
}
#define CALL(R, ...) [](void* f, u8* m) -> R { (void)m; typedef R Ret; __VA_ARGS__ }
#define F(...) ((Fn<__VA_ARGS__>::type)f)
int main(int argc, char** argv) {
    dll = LoadLibraryA(argc > 1 ? argv[1] : "subject.dll");
    if (!dll) return 9;
#ifdef LOADED
    g_delta = LOADED(dll) - kBase;
#else
    g_delta = (u8*)dll - kBase;
#endif
    test<int>("t_sum", D(t_sum), 0, CALL(int, return F(int, u8*, int)(m, pick(50));));
    test<int>("t_len", D(t_len), 1, CALL(int, return F(int, u8*)(m);));
    test<int>("t_cmp", D(t_cmp), 1, CALL(int, return F(int, u8*, u8*)(m, m + 512);));
    test<int>("t_sort", D(t_sort), 0, CALL(int, F(void, u8*, int)(m, pick(40)); return 0;));
    test<int>("t_crc", D(t_crc), 0, CALL(int, return F(int, u8*, u32)(m, pick(100));));
    test<int>("t_switch", D(t_switch), 0, CALL(int, int o = pick(16) - 1; int a = any() | 1; int b = pick(5000) + 2; return F(int, int, int, int)(o, a, b);));
    test<int>("t_divs", D(t_divs), 0, CALL(int, return F(int, int)(any());));
    test<int>("t_divu", D(t_divu), 0, CALL(int, return F(int, int)(any());));
    test<i64>("t_mix64", D(t_mix64), 0, CALL(i64, i64 a = any64(); i64 b = any64(); return F(i64, i64, i64, int)(a, b, any());));
    test<i64>("t_shift64", D(t_shift64), 0, CALL(i64, i64 a = any64(); return F(i64, i64, int)(a, any());));
    test<int>("t_less64", D(t_less64), 0, CALL(int, i64 a = any64(); i64 b = pick(3) ? any64() : a; return F(int, i64, i64)(a, b);));
    test<int>("t_atoi", D(t_atoi), 1, CALL(int, return F(int, u8*)(m);));
    test<int>("t_find", D(t_find), 2, CALL(int, int n = pick(200); int k = pick(2) ? ((int*)m)[pick(200)] : any(); return F(int, u8*, int, int)(m, n, k);));
    test<int>("t_reverse", D(t_reverse), 0, CALL(int, F(void, u8*, int)(m, pick(100)); return 0;));
    test<int>("t_bits", D(t_bits), 0, CALL(int, return F(int, int)(any());));
    test<int>("t_clamp", D(t_clamp), 0, CALL(int, int a = any(); int b = any(); int c = any(); return F(int, int, int, int)(a, b, c);));
    test<int>("t_fib", D(t_fib), 0, CALL(int, return F(int, int)(pick(12));));
    test<int>("t_itoa", D(t_itoa), 0, CALL(int, return F(int, int, u8*)(any(), m);));
    test<int>("t_args", D(t_args), 0, CALL(int, int v[7]; for (int& x : v) x = any(); return F(int, int, int, int, int, int, int, int)(v[0], v[1], v[2], v[3], v[4], v[5], v[6]);));
    test<int>("t_wrap8", D(t_wrap8), 0, CALL(int, u8 a = (u8)rnd(); return (int)F(u8, u8, u8)(a, (u8)rnd());));
    test<int>("t_wrap16", D(t_wrap16), 0, CALL(int, short a = (short)rnd(); return F(int, short, u16)(a, (u16)rnd());));
    test<int>("t_item", D(t_item), 0, CALL(int, int a = any(); F(void, u8*, int, char)(m, a, (char)rnd()); return 0;));
    test<int>("t_utf8", D(t_utf8), 0, CALL(int, return F(int, u8*, u8*)(m, m + 100);));
    test<int>("t_count", D(t_count), 1, CALL(int, return F(int, u8*, int (*)(int))(m, digit);));
    test<int>("t_state", D(t_state), 1, CALL(int, return F(int, u8*)(m);));
    test<int>("t_logic", D(t_logic), 0, CALL(int, int a = pick(10) - 1; int b = pick(10) - 1; return F(int, int, int, int)(a, b, pick(5));));
    test<int>("t_matrix", D(t_matrix), 0, CALL(int, F(void, u8*, u8*, u8*, int)(m, m + 256, m + 512, pick(8)); return 0;));
    test<int>("t_split", D(t_split), 0, CALL(int, F(void, int, u8*, u8*)(any(), m, m + 8); return 0;));
    test<int>("t_locals", D(t_locals), 0, CALL(int, int a = any(); return F(int, int, int)(a, any());));
    test<int>("t_hash", D(t_hash), 1, CALL(int, return F(int, u8*)(m);));
    test<int>("t_neg", D(t_neg), 0, CALL(int, int a = any(); return F(int, int, int)(a, any());));
    test<int>("t_swap", D(t_swap), 0, CALL(int, return F(int, int)(any());));
    test<int>("t_table", D(t_table), 0, CALL(int, return F(int, int)(pick(20) - 6);));
    test<int>("t_index", D(t_index), 0, CALL(int, int i = pick(40) + 20; return F(int, u8*, int, int)(m, i, pick(20));));
    test<i64>("t_wide", D(t_wide), 0, CALL(i64, return F(i64, u8*, int)(m + 80, pick(60) - 20);));
    test<double>("t_dot", D(t_dot), 3, CALL(double, return F(double, u8*, u8*, int)(m, m + 512, pick(60));));
    test<float>("t_lerp", D(t_lerp), 0, CALL(float, float a = any() / 64.f; float b = any() / 64.f; return F(float, float, float, float)(a, b, pick(300) / 100.f - 1);));
    test<double>("t_conv", D(t_conv), 0, CALL(double, int a = any(); u32 b = rnd(); return F(double, int, u32, float)(a, b, any() / 8.f);));
    test<int>("t_round", D(t_round), 0, CALL(int, return F(int, double)(pick(1000000) / 64.0 - 7000);));
    test<int>("t_fcmp", D(t_fcmp), 0, CALL(int, double a = pick(5); double b = pick(9) ? pick(5) : NAN; return F(int, double, double)(a, b);));
    test<int>("t_text", D(t_text), 0, CALL(int, return F(int, u8*, int)(m + pick(3), pick(9));));
    test<int>("t_big", D(t_big), 0, CALL(int, int a = any(); int b = any(); return F(int, int, int, int)(a, b, any());));
    test<int>("t_room", D(t_room), 1, CALL(int, return F(int, u8*, int)(m, any());));
    test<int>("t_duo", D(t_duo), 0, CALL(int, int a = any(); return F(int, int, int, u8*)(a, any(), m);));
    test<int>("t_bittest", D(t_bittest), 0, CALL(int, int a = any(); return F(int, u8*, int, int)(m, a, any());));
    test<int>("t_picks", D(t_picks), 0, CALL(int, int k = pick(10) - 4; return F(int, int, int)(pick(9) ? k : -4, pick(3) ? any() : pick(12) - 3);));
    test<int>("t_same", D(t_same), 1, CALL(int, if (pick(2)) { strcpy((char*)m + 512, (char*)m); if (pick(2)) m[512 + pick(3)] ^= 1; } return F(int, u8*, u8*, int)(m, m + 512, pick(4));));
#if defined(_M_X64) || defined(__x86_64__)
    test<int>("t_odd", D(t_odd), 0, CALL(int, return F(int, u8*, int)(m, any());));
#endif
    test<int>("t_near", D(t_near), 0, CALL(int, int a = pick(30); int b = pick(30); return F(int, u8*, u8*, int)(m + a, m + b, any());));
    test<int>("t_again", D(t_again), 0, CALL(int, return F(int, u8*, int)(m, any());));
    test<int>("t_buffer", D(t_buffer), 0, CALL(int, int a = any(); return F(int, int, int)(a, any());));
    test<int>("t_zeros", D(t_zeros), 0, CALL(int, int a = any(); return F(int, int, int)(a, any());));
    test<int>("t_place", D(t_place), 0, CALL(int, int a = any(); return F(int, int, int)(a, any());));
    test<int>("t_copies", D(t_copies), 0, CALL(int, return F(int, u8*, u8*, int)(m, m + 300, any());));
    test<int>("t_carry", D(t_carry), kSane, CALL(int, return F(int, u8*, u8*, int)(m, m + 256, any());));
    test<double>("t_heavy", D(t_heavy), 3, CALL(double, for (int i = 0; i < 40; ++i) { float f = (pick(2000) - 1000) / 8.f; memcpy(m + 512 + i * 4, &f, 4); } return F(double, u8*, u8*, int)(m, m + 512, any());));
    test<int>("t_raw", D(t_raw), 0, CALL(int, float a = pick(9) ? any() / 64.f : 1.f; double b = any() / 32.0; return F(int, float, double, int)(a, b, any());));
    test<int>("t_words", D(t_words), 0, CALL(int, return F(int, u8*, int)(m, any());));
    test<int>("t_two", D(t_two), 4, CALL(int, Two8 a; Two8 b; memcpy(&a, m, 8); memcpy(&b, m + 8, 8); return F(int, Two8, i64, Two8, float, u8*)(a, pick(99), b, pick(64) / 16.f, m + 64);));
    test<int>("t_move", D(t_move), 4, CALL(int, F(void, u8*, float)(m, pick(100) / 32.f); return 0;));
    test<int>("t_body", D(t_body), 0, CALL(int, return F(int, u8*, int)(m, pick(60000) - 30000);));
    test<int>("t_chain", D(t_chain), 0, CALL(int, for (int i = 0; i < 6; ++i) { int k = pick(9); memcpy(m + i * kBody + 24, &k, 4); } return F(int, u8*, int)(m, pick(7));));
    test<int>("t_local", D(t_local), 0, CALL(int, int a = any(); return F(int, int, int)(a, any());));
    test<int>("t_byval", D(t_byval), 0, CALL(int, int a = any(); int b = any(); return F(int, int, int, int)(a, b, pick(4));));
    printf("%d functions, %d wrong\n", ran, bad);
    return bad != 0;
}
