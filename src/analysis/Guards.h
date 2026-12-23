#pragma once
#include "core/ThreadPool.h"
#include "core/Types.h"
#include "image/Image.h"
#include <utility>
#include <vector>

namespace velocity_dism::analysis {

struct Guard {
    bool cpp     = false;
    bool funclet = false;
    bool counted = false;
    u32  handler = 0;
    u32  filter  = 0;
    u32  type    = 0;
    u32  adjectives = 0;
    i32  object  = 0;
    u32  block   = 0;
    i32  within  = -1;
    i32  low = 0, high = 0;
    std::vector<std::pair<u32, u32>> ranges;
    std::vector<std::pair<i32, i32>> states;
    std::vector<u32>                 resume;
};

struct Guarded {
    u32 fn     = 0;
    u32 anchor = 0;
    int frameReg = -1;
    i32 frameOff = 0;
    i32 state    = -4;
    std::vector<Guard> tries;
};

std::vector<Guarded> findGuards(const Image& img, ThreadPool& pool);

}
