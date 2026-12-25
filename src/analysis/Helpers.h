#pragma once
#include "image/Image.h"

namespace velocity_dism::analysis {

enum class Helper : u8 {
    None, Mul, SDiv, UDiv, SMod, UMod, SDivMod, UDivMod, Shl, Sar, Shr,
    ToDouble, ToFloat, UToDouble, UToFloat, FromDouble, UFromDouble, FromFloat, UFromFloat, NarrowFromDouble, NarrowFromFloat, FromReal, NarrowFromReal
};

struct HelperInfo {
    Helper      kind = Helper::None;
    const char* name = nullptr;
};

HelperInfo helperAt(const Image& img, VA va);
Helper     helperNamed(const char* name);

}
