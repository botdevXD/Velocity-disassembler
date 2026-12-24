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
bool stackCheck(const Image& img, VA target);
bool startsFunction(const Image& img, VA va);
bool followsPadding(const Image& img, VA va);
std::optional<FrameEffect> frameEffect(const Image& img, const disasm::Instruction* first, const disasm::Instruction* call);

}
