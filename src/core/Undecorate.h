#pragma once
#include <string>

namespace velocity_dism {

struct Undecorated {
    bool nameOnly = false;
    bool returns = false;
    bool tags = false;
};

std::string undecorate(const std::string& symbol, const Undecorated& how);

}
