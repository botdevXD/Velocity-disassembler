extern "C" {
int printf(const char*, ...);
void* malloc(unsigned long);
void free(void*);
int strcmp(const char*, const char*);
void* memcpy(void*, const void*, unsigned long);
extern int environ_count;
void abort() __attribute__((noreturn));
}
#define T extern "C" __attribute__((visibility("default"), noinline))
typedef unsigned char u8; typedef unsigned int u32; typedef unsigned long long u64; typedef long long i64;

struct Pair { i64 a, b; };
struct Mixed { double d; i64 n; };
struct Vec { float x, y, z; };
struct Big { i64 v[5]; };

struct Shape {
    int id;
    Shape(int i) : id(i) {}
    virtual ~Shape() {}
    virtual int area(int scale) { return id * scale; }
};
struct Box : Shape {
    int w, h;
    Box(int i, int a, int b) : Shape(i), w(a), h(b) {}
    int area(int scale) override { return w * h * scale + id; }
};
static int counter = 3;
static const char* const kNames[] = {"zero", "one", "two", "three", "four"};
int g_table[16];
T const char* nameOf(int i) { return i >= 0 && i < 5 ? kNames[i] : "none"; }
T i64 args6(int a, i64 b, short c, u8 d, int* e, char f) { return a + b * 2 - c + d * 4 + *e + f; }
T i64 args9(i64 a, i64 b, i64 c, i64 d, i64 e, i64 f, int g, int h, i64 i) { return a - b + c - d + e - f + g * 7 - h + i * 3; }
T double mixed(double a, int b, float c, i64 d, double e) { return a * b + c - d * e; }
T Pair two(i64 a, i64 b) { return {b + 1, a * 2}; }
T Mixed twoKinds(double a, i64 b) { return {a * 2, b + 1}; }
T Big five(i64 a) { Big b; for (int i = 0; i < 5; ++i) b.v[i] = a + i; return b; }
T float dot(Vec a, Vec b) { return a.x * b.x + a.y * b.y + a.z * b.z; }
T int choose(int k, int a) {
    switch (k) {
        case 0: return a + 1; case 1: return a * 3; case 2: return a - 7; case 3: return a ^ 0x55; case 4: return a << 3;
        case 5: return -a; case 6: return a / 3; case 7: return a % 10; case 8: return ~a; default: return 0;
    }
}
T int visit(Shape* s, int n) { return s->area(n) + ++counter; }
T Shape* make(int k) { return k ? new Box(k, 2, 3) : new Shape(9); }
T int guarded(int n) {
    char buffer[64];
    for (int i = 0; i < 64; ++i) buffer[i] = (char)(i * n);
    printf("%d %s\n", n, buffer);
    return buffer[n & 63];
}
T int risky(int n) { if (n < 0) throw n; if (n == 100) throw "hundred"; return n * 2; }
T int careful(int n) {
    Shape s(n);
    try { return risky(n) + s.area(2); }
    catch (int e) { return e - 1; }
    catch (const char* t) { return printf("%s\n", t); }
}
T int total(int n, ...) {
    __builtin_va_list v;
    __builtin_va_start(v, n);
    int s = 0;
    while (n--) s += __builtin_va_arg(v, int);
    __builtin_va_end(v);
    return s;
}
T int callTotal(int a, int b) { return total(3, a, b, 7) + printf("%d %f\n", a, (double)b); }
T int outside() { return environ_count + g_table[3]; }
#ifdef __LP64__
T u64 mul(u64 a, u64 b) { return (u64)((unsigned __int128)a * b >> 64); }
#endif
T void fill(int* p, int n) { for (int i = 0; i < n; ++i) p[i] = g_table[i & 15] + i; }
T void fail(const char* why) { printf("fatal: %s\n", why); abort(); }
T int check(const char* s) { if (!s) fail("null"); return strcmp(s, "secret") == 0; }
#ifdef MAIN
int main(int argc, char** argv) {
    Shape* s = make(argc);
    int r = visit(s, 4) + careful(argc) + check(argv[0]) + choose(argc, 5);
    delete s;
    return r;
}
#endif
