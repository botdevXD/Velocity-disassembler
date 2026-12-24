#pragma once
#include "core/Types.h"
#include <span>
#include <vector>

namespace velocity_dism::xpress {

std::vector<u8> pack(std::span<const u8> raw);
bool unpack(std::span<const u8> packed, u8* out, size_t size);

}
