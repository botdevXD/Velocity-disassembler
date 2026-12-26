double R_sqrt(double); float R_sqrtf(float); double R_fabs(double); float R_fabsf(float);
#ifdef __i386__
long long R_allmul(int, int, int, int); long long R_alldiv(int, int, int, int); long long R_allrem(int, int, int, int); unsigned long long R_aulldiv(int, int, int, int); unsigned long long R_aullrem(int, int, int, int);
#define isunordered(a, b) __builtin_isunordered(a, b)
#endif
#define __OFSUB__(a, b) __builtin_sub_overflow_p(a, b, (__typeof__(a))0)
#define JUMPOUT(x) __builtin_trap()
#define __ROR2__(x, n) ((unsigned short)((unsigned short)(x) >> ((n) & 15) | (unsigned short)(x) << (-(n) & 15)))
#define __ROR1__(x, n) ((unsigned char)((unsigned char)(x) >> ((n) & 7) | (unsigned char)(x) << (-(n) & 7)))
#define __OFMUL__(a, b) __builtin_mul_overflow_p(a, b, (__typeof__(a))0)
#define is_mul_ok(a, b) (sizeof((a) * (b)) == 8 ? !__builtin_mul_overflow_p((unsigned long long)(a), (unsigned long long)(b), 0ull) : !__builtin_mul_overflow_p((unsigned)(a), (unsigned)(b), 0u))
#define __OFADD__(a, b) __builtin_add_overflow_p(a, b, (__typeof__(a))0)
double R_libm_sse2_sqrt_precise(double);
#ifdef __x86_64__
static inline long long __mulh(long long a, long long b) { return (long long)(((__int128_t)a * b) >> 64); }
static inline unsigned long long __umulh(unsigned long long a, unsigned long long b) { return (unsigned long long)(((unsigned __int128)a * b) >> 64); }
#endif
#define _tzcnt(x) __builtin_ctz(x)
#ifdef __x86_64__
#define FASTCALL __attribute__((ms_abi))
#else
#define FASTCALL
#endif
#define R_memcpy memcpy
#define R_memset memset
#define R_memmove memmove
static int opaque_;
#define OPAQUE(x) ((x) + opaque_)
static inline void memset32(void* p, int v, size_t n) { int* q = (int*)p; while (n--) *q++ = v; }
static inline void memset64(void* p, long long v, size_t n) { long long* q = (long long*)p; while (n--) *q++ = v; }
static inline void memset16(void* p, short v, size_t n) { short* q = (short*)p; while (n--) *q++ = v; }
