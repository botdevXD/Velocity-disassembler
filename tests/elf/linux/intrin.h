#pragma once
#include <immintrin.h>
#include <stdlib.h>
#define __int64 long long
#define __int32 int
#define __int16 short
#define __int8 char
#define __fastcall
#define __cdecl
#define __stdcall
#define __thiscall
#define __noreturn
#define __usercall
#define _byteswap_ulong __builtin_bswap32
#define _byteswap_uint64 __builtin_bswap64
#define _byteswap_ushort __builtin_bswap16
#undef _rotl
#undef _rotr
#undef _rotl64
#undef _rotr64
#define _rotl(x, n) ((_DWORD)(x) << ((n) & 31) | (_DWORD)(x) >> (-(n) & 31))
#define _rotr(x, n) ((_DWORD)(x) >> ((n) & 31) | (_DWORD)(x) << (-(n) & 31))
#define _rotl64(x, n) ((_QWORD)(x) << ((n) & 63) | (_QWORD)(x) >> (-(n) & 63))
#define _rotr64(x, n) ((_QWORD)(x) >> ((n) & 63) | (_QWORD)(x) << (-(n) & 63))
#define _rotl16(x, n) ((_WORD)((_WORD)(x) << ((n) & 15) | (_WORD)(x) >> (-(n) & 15)))
#define _rotl8(x, n) ((_BYTE)((_BYTE)(x) << ((n) & 7) | (_BYTE)(x) >> (-(n) & 7)))
static __inline unsigned char _BitScanForward(unsigned* at, unsigned x) { if (x) *at = (unsigned)__builtin_ctz(x); return x != 0; }
static __inline unsigned char _BitScanReverse(unsigned* at, unsigned x) { if (x) *at = 31u - (unsigned)__builtin_clz(x); return x != 0; }
static __inline unsigned char _bittest(const void* p, int n) { return ((const unsigned*)p)[n >> 5] >> (n & 31) & 1; }
static __inline unsigned char _bittest64(const void* p, long long n) { return ((const unsigned long long*)p)[n >> 6] >> (n & 63) & 1; }
#define _InterlockedExchangeAdd(p, x) __sync_fetch_and_add((p), (x))
#define __readfsqword(x) 0ull
#define __readgsdword(x) 0u
