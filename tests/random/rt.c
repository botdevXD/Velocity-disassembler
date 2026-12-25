typedef long long i64; typedef unsigned long long u64;
double R_sqrt(double x) { return __builtin_sqrt(x); }
float R_sqrtf(float x) { return __builtin_sqrtf(x); }
double R_fabs(double x) { return __builtin_fabs(x); }
float R_fabsf(float x) { return __builtin_fabsf(x); }
#ifdef __i386__
#define P(h, l) (((u64)(unsigned)(h) << 32) | (unsigned)(l))
u64 R_allmul(int a, int b, int c, int d) { return P(b, a) * P(d, c); }
i64 R_alldiv(int a, int b, int c, int d) { return (i64)P(b, a) / (i64)P(d, c); }
i64 R_allrem(int a, int b, int c, int d) { return (i64)P(b, a) % (i64)P(d, c); }
u64 R_aulldiv(int a, int b, int c, int d) { return P(b, a) / P(d, c); }
u64 R_aullrem(int a, int b, int c, int d) { return P(b, a) % P(d, c); }
#endif
double R_libm_sse2_sqrt_precise(double x) { return __builtin_sqrt(x); }
