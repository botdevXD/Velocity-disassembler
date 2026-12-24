#pragma once
#include "image/Image.h"

namespace velocity_dism::analysis {

struct Abi {
    int  ints = 0, vecs = 0;
    int  intReg[6] = {-1, -1, -1, -1, -1, -1};
    bool shared = false;
    bool sysv = false;
    i64  firstStack = 4;
    u32  scratch = 0;

    int intIndex(int reg) const {
        for (int i = 0; i < ints; ++i) if (intReg[i] == reg) return i;
        return -1;
    }
    u16 all() const { return (u16)(((1u << ints) - 1) | ((1u << vecs) - 1) << 8); }
    u16 bit(int reg) const {
        if (reg >= 16) return reg < 16 + vecs ? (u16)(0x100u << (reg - 16)) : 0;
        const int i = intIndex(reg);
        return i < 0 ? 0 : (u16)(1u << i);
    }
    u16 extra(int reg) const {
        if (sysv) return reg == 10 ? 0x40 : reg == 11 ? 0x80 : 0;
        if (vecs != 4) return 0;
        return reg == 0 ? 0x10 : reg == 10 ? 0x20 : reg == 11 ? 0x40 : reg == 20 ? 0x1000 : reg == 21 ? 0x2000 : 0;
    }
    u16 extras() const { return sysv ? 0xC0 : vecs == 4 ? 0x3070 : 0; }
    u16 handed() const { return vecs ? static_cast<u16>((all() | extras()) & ~(extra(0) | bit(16))) : 0; }
    u32 kept() const { return sysv ? 0xFF00F028u : vecs == 4 ? 0xFFC0F0E8u : 0; }
    u32 places(u16 mask) const {
        u32 all = 0;
        for (int p = 0; p < 16; ++p) if (mask >> p & 1) all |= 1u << regOf(p);
        return all;
    }
    int regOf(int position) const {
        if (position >= 8) return 8 + position;
        if (position < ints) return intReg[position];
        return sysv ? position + 4 : position == 4 ? 0 : position + 5;
    }
    static constexpr u16 position(int i) { return (u16)(0x101u << i); }
};

inline const Abi& abiOf(const Image& img) {
    static const Abi x86{2, 0, {1, 2, -1, -1, -1, -1}, false, false, 4, 0x3F0007};
    static const Abi gcc86{3, 0, {0, 2, 1, -1, -1, -1}, false, false, 4, 0x3F0007};
    static const Abi win64{4, 4, {1, 2, 8, 9, -1, -1}, true, false, 0x28, 0x3F0F07};
    static const Abi sysv{6, 8, {7, 6, 2, 1, 8, 9}, false, true, 8, 0xFFFF0FC7};
    return !img.is64() ? img.format() == Format::Elf ? gcc86 : x86 : img.sysv() ? sysv : win64;
}

}
