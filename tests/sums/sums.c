#define EXPORT __declspec(dllexport)
typedef unsigned int u32;
typedef long long i64;
EXPORT i64 t_sum(int a, int b, i64 c) { return a + (b + 3 * c); }
EXPORT i64 t_unsigned(u32 a, u32 b, i64 c) { return a + (b + 3 * c); }
EXPORT i64 t_minus(int a, int b, i64 c) { return a + (b - c); }
EXPORT i64 t_product(int a, int b, i64 c) { return a * (b * (c + 1)); }
EXPORT i64 t_scaled(int a, int b, i64 c) { return a * (8 * c) + b; }
EXPORT i64 t_narrow(i64 c, u32 a, u32 b) { return c + (a + b); }
EXPORT i64 t_narrow_product(i64 c, u32 a, u32 b) { return c * (a * b); }
EXPORT i64 t_xor(int a, u32 b, i64 c) { return a ^ (b ^ c); }
EXPORT i64 t_or(int a, u32 b, i64 c) { return a | (b | c); }
EXPORT i64 t_plain(int a, int b, i64 c) { return a + b + c; }
EXPORT i64 t_front(int a, u32 b, i64 c) { return a + (b + 2 * c + c); }
EXPORT i64 t_equal(i64 c, u32 a, int b) { return (i64)a == (short)b ? c : 1; }
EXPORT double t_negated(double x, double y, double z) { return z - -(x - y); }
EXPORT double t_real_sum(double x, double y, double z) { return x + (y + z); }
EXPORT double t_real_product(double x, double y, double z) { return x * (y * z); }
