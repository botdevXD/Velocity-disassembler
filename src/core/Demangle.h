#pragma once
#include <string>
#include <vector>

namespace velocity_dism {

struct Demangled {
    std::string name;
    std::string full;
    std::vector<std::string> params;
    bool function = false;
};

bool demangle(const std::string& symbol, Demangled& out);
bool isMangled(const char* symbol);

char returnOfMicrosoft(const char* symbol);

std::string demangleLikeLlvm(const std::string& symbol);

}
