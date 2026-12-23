#pragma once
#include "analysis/Program.h"
#include <optional>
#include <string>
#include <vector>

namespace velocity_dism::decomp {

struct Param {
    std::string       name;
    DebugInfo::TypeId type = 0;
    bool byRef = false;
    int  loc = -1;
    i64  off = 0;
    int  w = 0;
    bool fp = false;
};

struct Proto {
    std::vector<Param> params;
    DebugInfo::TypeId  ret = 0;
    bool retRef = false;
    int  retW = 0;
    bool retFp = false;
    bool variadic = false;
    const char* conv = "";
};

std::optional<Proto> protoOf(const analysis::Program& prog, const analysis::Function& fn);

std::optional<Proto> protoOf(const analysis::Program& prog, DebugInfo::TypeId function);

}
