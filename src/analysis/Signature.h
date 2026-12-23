#pragma once
#include <optional>
#include <string>

namespace velocity_dism::analysis {

struct Signature {
    std::string kinds;
    bool        variadic = false;
    bool        member = false;
    bool        method = false;
};
std::optional<Signature> signatureOf(const char* symbol, bool macho);

char returnOf(const char* symbol, bool macho);

}
