#pragma once
#include "core/Types.h"
#include <map>
#include <string>
#include <vector>

namespace velocity_dism::gui {

struct Literal {
    int         from = 0, to = 0;
    int         column = 0;
    u64         value = 0;
    bool        hex = false;
    std::string suffix;
};

std::vector<Literal> literals(const std::string& line, bool asmLine);

struct NumberBase { bool hex = false; u64 value = 0; };
using NumberBases = std::map<i64, std::map<int, NumberBase>>;
std::string withBases(std::string line, i64 row, const NumberBases& bases, bool asmLine);

}
