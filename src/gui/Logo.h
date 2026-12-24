#pragma once
#include <vector>

namespace velocity_dism::gui {

inline constexpr int kLogoSize = 256;
std::vector<unsigned char> shrinkLogo(const std::vector<unsigned char>& rgba, int size);

}
