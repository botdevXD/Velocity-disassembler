#ifdef __APPLE__
#define _byteswap_ulong __builtin_bswap32
#define _rotl __builtin_rotateleft32
#define __declspec(x) __attribute__((x))
#define T __attribute__((visibility("default"), noinline))
#elif defined(__linux__)
#define _byteswap_ulong __builtin_bswap32
#define _rotl(x, n) ((unsigned)(x) << (n) | (unsigned)(x) >> (32 - (n)))
#define __declspec(x) __attribute__((x))
#define T __attribute__((visibility("default"), noinline))
#else
#include <intrin.h>
#pragma warning(disable : 4244 4018 4146 4267)
#define T __declspec(dllexport) __declspec(noinline)
#endif
#include <string.h>
typedef unsigned char u8; typedef unsigned short u16; typedef unsigned int u32; typedef unsigned long long u64; typedef long long i64;

T int  t_sum(const int* a, int n) { int s = 0; for (int i = 0; i < n; ++i) s += a[i]; return s; }
T int  t_len(const char* s) { int n = 0; while (s[n]) ++n; return n; }
T int  t_cmp(const u8* a, const u8* b) { while (*a && *a == *b) { ++a; ++b; } return (int)*a - *b; }
T void t_sort(int* a, int n) {
    for (int i = 0; i < n - 1; ++i)
        for (int j = 0; j < n - 1 - i; ++j)
            if (a[j] > a[j + 1]) { int t = a[j]; a[j] = a[j + 1]; a[j + 1] = t; }
}
T u32  t_crc(const u8* p, u32 n) {
    u32 c = 0xFFFFFFFF;
    for (u32 i = 0; i < n; ++i) { c ^= p[i]; for (int k = 0; k < 8; ++k) c = (c >> 1) ^ (0xEDB88320 & (0u - (c & 1))); }
    return ~c;
}
T int  t_switch(int op, int a, int b) {
    switch (op) {
        case 0: return a + b;  case 1: return a - b;  case 2: return a * b;
        case 3: return b ? a / (b | 1) : 0;           case 4: return a & b;
        case 5: return a | b;  case 6: return a ^ b;  case 7: return a << (b & 31);
        case 9: return a >> (b & 31);                 case 12: return a == b;
        default: return -1;
    }
}
T int  t_divs(int a) { return a / 7 + a % 10 * 3 - a / 16 + a % 8; }
T u32  t_divu(u32 a) { return a / 10 + a % 7 * 5 + a / 3; }
T i64  t_mix64(i64 a, i64 b, int c) { return ((a + b) ^ (a >> 5)) - b * 3 + c; }
T u64  t_shift64(u64 a, int c) { return (a << 13 | a >> 51) + (a >> (c & 63)); }
T int  t_less64(i64 a, i64 b) { return a < b ? 1 : a == b ? 0 : -1; }
T int  t_atoi(const char* s) {
    int neg = 0, v = 0;
    while (*s == ' ' || *s == '\t') ++s;
    if (*s == '-') { neg = 1; ++s; } else if (*s == '+') ++s;
    while (*s >= '0' && *s <= '9') v = v * 10 + (*s++ - '0');
    return neg ? -v : v;
}
T int  t_find(const int* a, int n, int key) {
    int lo = 0, hi = n - 1;
    while (lo <= hi) { int m = (lo + hi) / 2; if (a[m] == key) return m; if (a[m] < key) lo = m + 1; else hi = m - 1; }
    return -1;
}
T void t_reverse(char* s, int n) { char* e = s + n - 1; while (s < e) { char t = *s; *s++ = *e; *e-- = t; } }
T int  t_bits(u32 v) { int n = 0; while (v) { v &= v - 1; ++n; } return n + (int)_rotl(n, 3); }
T int  t_clamp(int v, int lo, int hi) { return v < lo ? lo : v > hi ? hi : v; }
T int  t_fib(int n) { return n < 2 ? n : t_fib(n - 1) + t_fib(n - 2); }
T int  t_itoa(int v, char* out) {
    char tmp[16]; int n = 0, k = 0; u32 u = v < 0 ? 0u - (u32)v : (u32)v;
    do { tmp[n++] = (char)('0' + u % 10); u /= 10; } while (u);
    if (v < 0) out[k++] = '-';
    while (n) out[k++] = tmp[--n];
    out[k] = 0;
    return k;
}
T int  t_args(int a, int b, int c, int d, int e, int f, int g) { return a - b * 2 + c * 3 - d * 4 + e * 5 - f * 6 + g * 7; }
T u8   t_wrap8(u8 a, u8 b) { a += b; a ^= (u8)(a << 3); return (u8)(a - 5) > 100 ? (u8)(a * 3) : (u8)(a >> 2); }
T int  t_wrap16(short a, u16 b) { a = (short)(a + b); return a < 0 ? a * 2 : (u16)(a - 300); }
typedef struct Item { int id; short kind; char tag; char pad; float weight; void* next; i64 total; } Item;
T void t_item(Item* it, int id, char tag) {
    it->id = id; it->kind = (short)(id >> 3); it->tag = tag; it->total += id; it->total *= 2;
    if (it->kind & 1) { it->id |= 0x100; it->tag++; }
    if (tag > 'm') it->total = -it->total;
}
T int  t_utf8(const u8* s, u32* out) {
    if (s[0] < 0x80) { *out = s[0]; return 1; }
    if ((s[0] & 0xE0) == 0xC0) { *out = (s[0] & 31) << 6 | (s[1] & 63); return 2; }
    if ((s[0] & 0xF0) == 0xE0) { *out = (s[0] & 15) << 12 | (s[1] & 63) << 6 | (s[2] & 63); return 3; }
    *out = 0xFFFD; return 0;
}
T int  t_count(const char* s, int (*pred)(int)) { int n = 0; for (; *s; ++s) if (pred(*s)) ++n; return n; }
T int  t_state(const char* s) {
    int st = 0, words = 0, nums = 0;
    for (;; ++s) {
        char c = *s;
        if (!c) break;
        if (c == '#') { while (*s && *s != '\n') ++s; if (!*s) break; continue; }
        if (st == 0) { if (c >= '0' && c <= '9') { ++nums; st = 1; } else if (c != ' ') { ++words; st = 2; } }
        else if (c == ' ' || c == '\n') st = 0;
        else if (st == 1 && (c < '0' || c > '9')) return -1;
    }
    return words * 100 + nums;
}
T int  t_logic(int a, int b, int c) { if ((a > 3 && b < 7) || (c != 2 && a == b)) return a + 1; if (a && !b && c > a) return b - c; return !a == !c; }
T void t_matrix(const int* a, const int* b, int* r, int n) {
    for (int i = 0; i < n; ++i) for (int j = 0; j < n; ++j) { int s = 0; for (int k = 0; k < n; ++k) s += a[i * n + k] * b[k * n + j]; r[i * n + j] = s; }
}
T void t_split(int v, int* q, int* r) { int x, y; x = v / 13; y = v % 13; if (y < 0) { y += 13; --x; } *q = x; *r = y; }
static __declspec(noinline) void swap2(int* a, int* b) { int t = *a; *a = *b + 1; *b = t - 1; }
T int  t_locals(int a, int b) { int x = a * 3, y = b ^ 0x55; swap2(&x, &y); if (x > y) swap2(&y, &x); return x * 1000 + y; }
T u32  t_hash(const char* s) { u32 h = 2166136261u; while (*s) { h = (h ^ (u8)*s++) * 16777619u; h ^= h >> 13; } return h; }
T int  t_neg(int a, int b) { int m = -(a < b); return (m & a) | (~m & b); }
T u32  t_swap(u32 a) { return _byteswap_ulong(a) ^ (a >> 16 | a << 16); }
T int  t_table(int i) { static const int g_k[] = {3, 1, 4, 1, 5, 9, 2, 6}; return i >= 0 && i < 8 ? g_k[i] * 2 : g_k[i & 7]; }
static int g_calls; static u8 g_seen[64];
T int  t_global(int i) { ++g_calls; if (g_seen[i & 63]) return g_calls; g_seen[i & 63] = 1; return -g_calls; }
T int  t_index(const short* a, int i, int k) { return a[i * 2 + 1] + a[(i << 1) - k]; }
T i64  t_wide(const int* p, int i) { return (i64)p[i] * 16 + (i64)i * -8 + (u32)p[i + 1]; }
T double t_dot(const double* a, const double* b, int n) { double s = 0; for (int i = 0; i < n; ++i) s += a[i] * b[i]; return s; }
T float t_lerp(float a, float b, float t) { return t < 0 ? a : t > 1 ? b : a + (b - a) * t; }
T double t_conv(int a, u32 b, float c) { return (double)a * 0.5 + (double)b - (double)c; }
T int  t_round(double d) { return d >= 0 ? (int)(d + 0.5) : (int)(d - 0.5); }
T int  t_fcmp(double a, double b) { if (a > b) return 1; if (a < b) return -1; return a == b ? 0 : 7; }
T int  t_text(char* p, int k) {
    switch (k) {
        case 0: memcpy(p, "SignalingOperation", 19); return p[4];
        case 1: memcpy(p + 3, "placeId", 8); return p[3] + p[9];
        case 2: memcpy(p, "}}\n", 3); return p[2];
        case 3: memcpy(p + 2, "a\0b\0\0c-with zeros", 18); return p[4];
        case 4: *(int*)p = 5; memcpy(p + 4, "after a number", 15); *(int*)(p + 20) = 77; return p[8];
        case 5: memcpy(p, "no end here at all, it goes on", 30); return p[29];
        case 6: p[0] = 'x'; p[1] = 0; p[2] = 1; *(short*)(p + 4) = 'A'; *(int*)(p + 8) = 0x404040; return p[1];
        case 7: memcpy(p, "line\n\t\"quoted\" \\ and more", 26); p[5] = '!'; return p[5];
        default: memcpy(p + 5, L"wide text", 20); return p[7];
    }
}
T int  t_near(char* p, char* q, int n) {
    int r = 0;
    *(int*)p = 0x64636261; r += q[1]; *(int*)(p + 4) = 0x68676665; q[2] = (char)n; p[8] = 0; r = r * 31 + q[3];
    *(int*)(p + 16) = 0x34333231; *(int*)(p + 20) = 0x38373635; r = r * 31 + q[0]; p[24] = 'z'; p[25] = 0; *(short*)(q + 5) = (short)r;
    return r;
}
T int  t_again(char* p, int v) {
    *(i64*)p = 0; memcpy(p, "false", 6); if (v & 1) { memcpy(p + 1, "ore", 3); p[4] = 0; }
    *(int*)(p + 60) = 0; memcpy(p + 48, "Experimental", 12); *(volatile char*)(p + 60) = 0; *(i64*)(p + 80) = 0; *(int*)(p + 76) = 0x64636261; *(volatile char*)(p + 80) = 0; p[81] = 'x';
    if (!(v & 6)) { memcpy(p + 32, "nothing here", 12); p[44] = (char)(v & 6); } else { memcpy(p + 32, "something else", 14); p[46] = (char)(v & 6); }
    return p[1] + p[6];
}
static __declspec(noinline) int blend(char* s, int n) { int h = 7; for (int i = 0; i < n; ++i) { h = h * 33 + s[i]; s[i] ^= (char)h; } return h; }
T int  t_buffer(int a, int b) {
    char s[16], l[48]; int h;
    memset(s, 0, sizeof s); memcpy(s, "BodyTypeScale", 14); memset(l, 0, sizeof l); if (a & 1) memcpy(l + 8, "in the middle", 13);
    h = blend(s, 16); h = h * 5 + blend(l, 48); l[(b & 31) + 3] = (char)b; if (a & 2) { memcpy(s, "text", 5); memset(l, 0, 40); }
    return h * 3 + blend(l, 48) + blend(s, 16) + s[a & 15];
}
typedef struct Many { i64 id, begin, end, cap; int used, left; double d[4]; char tag; } Many;
static __declspec(noinline) i64 gather(Many* m, int k) { m->begin += k; m->d[k & 3] += k; m->used ^= k; return m->id + m->end * 3 + m->cap + m->left; }
T int  t_zeros(int a, int b) {
    Many m, n; i64 r; memset(&m, 0, sizeof m); memset(&n, 0, sizeof n);
    if (a & 1) { m.id = b; n.end = a; } r = gather(&m, a & 0xFFF) + gather(&n, b & 0xFF);
    if (a & 4) memset(&m, 0, sizeof m);
    return (int)(r + m.begin * 7 + n.begin + (int)m.d[a & 3] + (int)n.d[1] + m.used + n.tag);
}
static char g_text[64];
T int  t_place(int i, int k) {
    if (k & 1) memcpy(g_text, "127.0.0.1", 10); else memcpy(g_text + 1, "localhost:8080", 14);
    if (k & 2) memcpy(g_text + 20, "end of it", 10);
    return g_text[i & 31] * 3 + g_text[(i >> 5) & 31];
}
T int  t_copies(char* p, char* q, int n) { memcpy(p, q, n & 63); memset(q + 64, n & 1 ? -1 : n, (n >> 6) & 63); memmove(p + 128, p + 130, 40); return memcmp(p, q, 16) > 0 ? 1 : (int)strlen("fixed") + p[3]; }
typedef struct Mixed { double a, b; float x, y, z, w; i64 id; int n; } Mixed;
T int  t_carry(Mixed* p, const Mixed* q, int k) {
    double d = k & 1 ? q->a : q->b; float f = k & 2 ? q->x : q[1].y; double e = 0; int r = 0;
    p->b = d; p->a = q[1].a; p->x = f; p->w = q[1].z;
    if (k & 4) e = q[1].b;
    p[1].a = e; p[1].z = p->x; p[1].y = k & 8 ? q->z : 0;
    if (k & 16) r = *(int*)&p[1].z ^ (int)*(i64*)&p[1].a;
    return r + p->n;
}
T double t_heavy(double* p, float* q, int k) {
    double best = p[0]; float low = q[0]; int i;
    for (i = 1; i < 8; ++i) { if (p[i] > best) best = p[i]; if (q[i] < low) low = q[i]; }
    p[8] = best; q[40] = low; q[41] = q[k & 7]; p[9] = p[k & 7]; q[42] = q[41] * 2 + low; p[10] = k & 1 ? p[9] : p[1];
    return best * 0.5 + low + p[10];
}
T int  t_raw(float f, double d, int k) {
    int i; i64 v; float g; double e; memcpy(&i, &f, 4); memcpy(&v, &d, 8);
    if ((i & 0x7FFFFFFF) > 0x7F000000) i ^= 0x55; v = (v & 0x7FFFFFFFFFFFFFFFLL) >> (k & 15); if (i == 0x3F800000) return 1;
    memcpy(&g, &i, 4); memcpy(&e, &v, 8);
    return (g < 2 ? 3 : 5) + (e > 1 ? 7 : 11) + (int)(v >> 32) + (i >> 23);
}
T int  t_words(char* p, int k) {
    memcpy(p, k & 1 ? "Generators" : "deprecated", 11); memcpy(p + 16, k & 2 ? "No Status" : "Some text", 10); if (k & 4) memcpy(p + 32, p, 8);
    return p[k & 7] + p[17];
}
typedef struct Two { float x, y; } Two;
T int  t_two(Two a, i64 n, Two b, float f, Two* p) {
    if (a.x < 0 || a.y < 0) a.x = b.y; if (b.x != 0) b.x = b.x < 0 ? b.x * 3 : b.x * f;
    p[0] = a; p[1] = b; p[2].x = a.x + b.x; return (int)n + (a.x > b.y ? 3 : 1) + (p[1].x > 2 ? 5 : 0);
}
typedef enum Kind { kNone, kOne, kTwo, kMany = 7 } Kind;
typedef struct Vec { float x, y, z; } Vec;
typedef struct Pair { short lo, hi; } Pair;
typedef struct Body { Vec pos, vel; Kind kind; u8 flags[6]; short hits[5]; struct Body* next; Item items[2]; Pair ends; i64 big; } Body;
T void t_move(Body* b, float dt) {
    b->pos.x += b->vel.x * dt; b->pos.y += b->vel.y * dt; b->pos.z += b->vel.z * dt;
    if (b->pos.y < 0) { b->pos.y = 0; b->vel.y = -b->vel.y * 0.5f; b->hits[0]++; }
}
T int  t_body(Body* b, int i) {
    int s = 0;
    for (int k = 0; k < 6; ++k) s += b->flags[k] * (k + 1);
    for (int k = 0; k < 5; ++k) if (b->hits[k] > i) ++s; else b->hits[k] = (short)(i + k);
    b->items[i & 1].id = s; b->items[1].total += b->items[0].kind; b->items[0].tag = (char)i;
    b->ends.lo = b->ends.hi; b->ends.hi = (short)s; b->big ^= (i64)s << 20;
    return s + b->ends.lo;
}
T int  t_chain(Body* b, int n) {
    Body *head = 0, *p; int s = 0;
    for (int i = 0; i < n; ++i) { b[i].next = head; head = &b[i]; }
    for (p = head; p; p = p->next) { s = s * 3 + p->items[1].id; if (p->kind == kTwo) s ^= 0x55; else if (p->kind == kMany) break; }
    for (int i = 0; i < n; ++i) b[i].next = 0;
    return s;
}
static __declspec(noinline) void spin(Vec* v, Pair* p, int n) { for (int i = 0; i < n; ++i) { float t = v->x; v->x = v->y; v->y = v->z; v->z = t; p->lo += p->hi; p->hi ^= (short)i; } }
T int  t_local(int a, int b) { Vec v; Pair p; v.x = (float)(a & 255); v.y = (float)(b & 255); v.z = 3; p.lo = (short)a; p.hi = (short)b; spin(&v, &p, (a & 3) + 1); return (int)(v.x * 2 + v.y - v.z) + p.lo * 3 - p.hi; }
static __declspec(noinline) int byval(Pair p, Vec v, Kind k) { switch (k) { case kNone: return p.lo; case kOne: return p.hi; case kTwo: return (int)v.x; default: return (int)(v.y + v.z); } }
T int  t_byval(int a, int b, int k) { Pair p; Vec v; p.lo = (short)a; p.hi = (short)b; v.x = (float)(short)a; v.y = (float)(b & 1023); v.z = 1; return byval(p, v, (Kind)(k & 3)) + p.lo; }
static Body g_body; static Vec g_path[8];
T int  t_statics(int i, int v) { g_body.items[i & 1].id += v & 0xFFFF; g_body.flags[2] ^= (u8)v; g_path[i & 7].y += (float)(v & 15); return g_body.items[0].id * 2 + g_body.items[1].id + g_body.flags[2] + (int)g_path[3].y; }
T int  t_big(int a, int b, int c) { volatile int t[3000]; t[a & 1023] = b; t[1024 + (b & 1023)] = c; return t[a & 1023] * 3 + t[1024 + (b & 1023)] - a; }
T int  t_room(const char* s, int n) {
    int size = (n & 255) + 16, k = 0;
#ifdef _MSC_VER
    char* p = (char*)_alloca(size);
#else
    static char p[280];
#endif
    memset(p, 0, size); memcpy(p, s, n & 255);
    for (int i = 0; i < size; ++i) k = k * 31 + p[i];
    return k + n;
}
typedef struct Duo { int a, b; } Duo;
static __declspec(noinline) void turned(Duo* out, int a, int b) { Duo r; r.a = b; r.b = a ^ 7; out[1] = r; r.a = 1; r.b = 2; out[0] = r; }
T int  t_duo(int a, int b, Duo* out) { turned(out, a, b); return out[1].a * 3 + out[1].b; }
T int  t_bittest(const int* p, int a, int n) { int s = 0; if (a >> (n & 31) & 1) s = 3; if (p[2] >> (n & 31) & 1) s += 8; if ((a + 5) & 0x100000) s += p[1]; return s; }
T int  t_picks(int k, int v) {
    for (int i = 0; i < 3; ++i) {
        if (k == 1) v += 5; else if (k == 2 || k == 3) v *= 3; else if (k == 7) { v -= 9; k = 1; } else if (k == -4) return v ^ 1; else v ^= i;
    }
    if (v == 4) return 11; if (v == 5) return 12; if (v == 6) return 13;
    return v + k;
}
T int  t_same(const char* a, const char* b, int w) { if (w & 1) return !strcmp(a, b); return strcmp(a, b) < 0 ? 5 : w; }
#if defined(__linux__) && defined(__x86_64__)
__asm__(R"(
.intel_syntax noprefix
.text
.type odd_core, @function
odd_core:
1:
    paddd   xmm10, xmm9
    pxor    xmm9, xmm10
    pshufd  xmm9, xmm9, 0x39
    lea     r11, [r11 + r11 * 2 + 7]
    dec     r10d
    jnz     1b
    movdqa  xmm1, xmm10
    lea     rbx, [r11 + 5]
    mov     r8, r11
    ret
.size odd_core, . - odd_core
.globl t_odd
.type t_odd, @function
t_odd:
    push    rbx
    movdqu  xmm10, [rdi]
    movdqu  xmm9, [rdi + 16]
    movsxd  r11, esi
    mov     r10d, esi
    and     r10d, 7
    inc     r10d
    call    odd_core
    movdqu  [rdi], xmm1
    movdqu  [rdi + 48], xmm9
    mov     [rdi + 64], rbx
    mov     eax, r8d
    pop     rbx
    ret
.size t_odd, . - t_odd
.att_syntax
)");
#endif
