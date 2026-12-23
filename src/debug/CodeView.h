#pragma once
#include "core/Types.h"
#include <cstring>

namespace velocity_dism::cv {

enum : u16 {
    LF_MODIFIER = 0x1001, LF_POINTER = 0x1002, LF_PROCEDURE = 0x1008, LF_MFUNCTION = 0x1009,
    LF_ARGLIST = 0x1201, LF_FIELDLIST = 0x1203, LF_BITFIELD = 0x1205, LF_METHODLIST = 0x1206,
    LF_BCLASS = 0x1400, LF_VBCLASS = 0x1401, LF_IVBCLASS = 0x1402, LF_INDEX = 0x1404, LF_VFUNCTAB = 0x1409, LF_VFUNCOFF = 0x140C,
    LF_ENUMERATE = 0x1502, LF_ARRAY = 0x1503, LF_CLASS = 0x1504, LF_STRUCTURE = 0x1505, LF_UNION = 0x1506, LF_ENUM = 0x1507,
    LF_MEMBER = 0x150D, LF_STMEMBER = 0x150E, LF_METHOD = 0x150F, LF_NESTTYPE = 0x1510, LF_ONEMETHOD = 0x1511,
    LF_INTERFACE = 0x1519, LF_BINTERFACE = 0x151A,
    LF_FUNC_ID = 0x1601, LF_MFUNC_ID = 0x1602,
};
enum : u16 {
    S_END = 0x0006, S_FRAMEPROC = 0x1012, S_THUNK32 = 0x1102, S_BLOCK32 = 0x1103, S_WITH32 = 0x1104, S_REGISTER = 0x1106,
    S_COMPILE2 = 0x1116, S_COMPILE3 = 0x113C, S_BPREL32 = 0x110B, S_LDATA32 = 0x110C, S_GDATA32 = 0x110D, S_PUB32 = 0x110E, S_LPROC32 = 0x110F, S_GPROC32 = 0x1110, S_REGREL32 = 0x1111,
    S_SEPCODE = 0x1132, S_LOCAL = 0x113E, S_DEFRANGE_FRAMEPOINTER_REL = 0x1142, S_DEFRANGE_FRAMEPOINTER_REL_FULL_SCOPE = 0x1144, S_DEFRANGE_REGISTER_REL = 0x1145,
    S_LPROC32_ID = 0x1146, S_GPROC32_ID = 0x1147, S_INLINESITE = 0x114D, S_INLINESITE_END = 0x114E, S_PROC_ID_END = 0x114F,
    S_LPROC32_DPC = 0x1155, S_LPROC32_DPC_ID = 0x1156, S_INLINESITE2 = 0x115D,
};
enum : u16 { kRegEbx = 20, kRegEbp = 22, kRegRbp = 334, kRegRsp = 335, kRegR13 = 341, kRegVFrame = 30006, kRegFrame = 0xFFFF };

template <class T>
T get(const u8* p) { T v; std::memcpy(&v, p, sizeof v); return v; }

struct Cursor {
    const u8* p;
    const u8* end;
    bool bad = false;

    template <class T>
    T get() {
        if (bad || (size_t)(end - p) < sizeof(T)) { bad = true; p = end; return T{}; }
        T v;
        std::memcpy(&v, p, sizeof v);
        p += sizeof v;
        return v;
    }
    u64 number() {
        const u16 v = get<u16>();
        if (v < 0x8000) return v;
        switch (v) {
            case 0x8000: return (u64)(i64)get<i8>();
            case 0x8001: return (u64)(i64)get<i16>();
            case 0x8002: return get<u16>();
            case 0x8003: return (u64)(i64)get<i32>();
            case 0x8004: return get<u32>();
            case 0x8009: case 0x800A: return get<u64>();
            default: bad = true; return 0;
        }
    }
    const char* text() {
        if (bad) return "";
        const void* z = std::memchr(p, 0, (size_t)(end - p));
        if (!z) { bad = true; p = end; return ""; }
        const char* s = reinterpret_cast<const char*>(p);
        p = static_cast<const u8*>(z) + 1;
        return s;
    }
};

}
