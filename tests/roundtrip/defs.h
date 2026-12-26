#pragma once
#include <intrin.h>
#include <math.h>
#include <string.h>
#include <wchar.h>
#define qmemcpy memcpy
#define __noreturn
#define alloca _alloca
#pragma warning(disable : 4047 4024 4022 4133 4700 4701 4703 4090 4244 4018 4101 4312 4311 4305 4309 4245 4146 4102 4152 4028 4029 4113 4057 4100 4127 4189 4293 4307 4340 4142 4267 4456 4702 4706 4310 4210 4702 4740 4715 4716)
typedef unsigned char _BYTE; typedef unsigned short _WORD; typedef unsigned int _DWORD; typedef unsigned __int64 _QWORD;
#ifdef __linux__
typedef __m128i_u _OWORD;
#else
typedef __m128i _OWORD;
#endif
#define bool _Bool
#define __int128 __m128i
#define nullptr 0
#define PART(t, x, i) (((t*)&(x))[i])
#define LOBYTE(x) PART(_BYTE, x, 0)
#define BYTE1(x) PART(_BYTE, x, 1)
#define BYTE2(x) PART(_BYTE, x, 2)
#define BYTE3(x) PART(_BYTE, x, 3)
#define BYTE4(x) PART(_BYTE, x, 4)
#define BYTE5(x) PART(_BYTE, x, 5)
#define BYTE6(x) PART(_BYTE, x, 6)
#define BYTE7(x) PART(_BYTE, x, 7)
#define BYTE8(x) PART(_BYTE, x, 8)
#define BYTE9(x) PART(_BYTE, x, 9)
#define BYTE10(x) PART(_BYTE, x, 10)
#define BYTE11(x) PART(_BYTE, x, 11)
#define BYTE12(x) PART(_BYTE, x, 12)
#define BYTE13(x) PART(_BYTE, x, 13)
#define BYTE14(x) PART(_BYTE, x, 14)
#define HIBYTE(x) PART(_BYTE, x, sizeof(x) - 1)
#define LOWORD(x) PART(_WORD, x, 0)
#define WORD1(x) PART(_WORD, x, 1)
#define WORD2(x) PART(_WORD, x, 2)
#define WORD3(x) PART(_WORD, x, 3)
#define WORD4(x) PART(_WORD, x, 4)
#define WORD5(x) PART(_WORD, x, 5)
#define WORD6(x) PART(_WORD, x, 6)
#define HIWORD(x) PART(_WORD, x, sizeof(x) / 2 - 1)
#define LODWORD(x) PART(_DWORD, x, 0)
#define DWORD1(x) PART(_DWORD, x, 1)
#define DWORD2(x) PART(_DWORD, x, 2)
#define HIDWORD(x) PART(_DWORD, x, sizeof(x) / 4 - 1)
#define LOQWORD(x) PART(_QWORD, x, 0)
#define HIQWORD(x) PART(_QWORD, x, 1)
#define __ROL4__(x, n) _rotl((x), (n))
#define __ROR4__(x, n) _rotr((x), (n))
#define __ROL8__(x, n) _rotl64((x), (n))
#define __ROR8__(x, n) _rotr64((x), (n))
#define __ROL2__(x, n) _rotl16((x), (n))
#define __ROL1__(x, n) _rotl8((x), (n))
#define __PAIR64__(h, l) (((_QWORD)(_DWORD)(h) << 32) | (_DWORD)(l))
#define __SPAIR64__(h, l) ((__int64)__PAIR64__(h, l))
#define is_mul_ok(a, b) (!(b) || (sizeof((a) * (b)) == 8 ? (unsigned __int64)(a) <= ~0ull / (unsigned __int64)(b) : (_DWORD)(a) <= 0xFFFFFFFFu / (_DWORD)(b)))
#define __CFADD__(a, b) ((_DWORD)((_DWORD)(a) + (_DWORD)(b)) < (_DWORD)(a))
static __inline float COERCE_FLOAT(_DWORD x) { return *(float*)&x; }
static __inline double COERCE_DOUBLE(_QWORD x) { return *(double*)&x; }
static __inline _DWORD COERCE_UNSIGNED_INT(float x) { return *(_DWORD*)&x; }
static __inline _QWORD COERCE_UNSIGNED_INT64(double x) { return *(_QWORD*)&x; }
#ifndef _M_X64
static __inline __int64 _mm_cvtsi128_si64(__m128i x) { return *(__int64*)&x; }
static __inline __m128i _mm_cvtsi64_si128(__int64 x) { return _mm_loadl_epi64((const __m128i*)&x); }
#endif
#if defined(_M_X64) || defined(__x86_64__)
extern __int64 _RAX, _RBX, _RCX, _RDX, _RSI, _RDI, _RBP, _R8, _R9, _R10, _R11, _R12, _R13, _R14, _R15;
extern __m128i _XMM0, _XMM1, _XMM2, _XMM3, _XMM4, _XMM5, _XMM6, _XMM7, _XMM8, _XMM9, _XMM10, _XMM11, _XMM12, _XMM13, _XMM14, _XMM15;
#endif
