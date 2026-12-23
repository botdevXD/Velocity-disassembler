#pragma once
#include "pe/PEFormat.h"
#include "image/Image.h"
#include <cstring>

namespace velocity_dism::analysis {

struct UnwindRefs {
    u32 parent  = 0;
    u32 handler = 0;
};

template <class F>
void forEachRuntimeFunction(const Image& img, F&& f) {
    const auto& dir = img.directory(pe::DIR_EXCEPTION);
    const u64 size = img.imageSize();
    if (!img.is64() || !dir.VirtualAddress || (u64)dir.VirtualAddress + dir.Size > size) return;
    const u8* mem = img.imageData();
    const u32 to = dir.VirtualAddress + dir.Size / 12 * 12;
    for (u32 r = dir.VirtualAddress; r < to; r += 12) {
        u32 e[3];
        std::memcpy(e, mem + r, 12);
        if (!e[0] || e[0] >= e[1] || e[1] > size) continue;
        UnwindRefs u;
        if (!(e[2] & 1) && e[2] + 4ull <= size) {
            const u8  flags = mem[e[2]] >> 3;
            const u32 after = e[2] + 4 + 2 * ((mem[e[2] + 2] + 1u) & ~1u);
            if ((flags & 4) && after + 12ull <= size) u.parent = after;
            else if ((flags & 3) && after + 4ull <= size) u.handler = after;
        }
        f(r, e, u);
    }
}

}
