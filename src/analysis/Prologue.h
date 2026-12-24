#pragma once
#include "disasm/Instruction.h"
#include "image/Image.h"
#include <optional>

namespace velocity_dism::analysis {

struct FrameEffect {
    bool enters = false;
    i32  frame  = 0;
    i32  stack  = 0;
    i32  slot   = 0;
    i32  saved  = 0;
};

bool stackProbe(const Image& img, VA target);
std::optional<FrameEffect> frameEffect(const Image& img, const disasm::Instruction* first, const disasm::Instruction* call);

}
