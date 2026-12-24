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
