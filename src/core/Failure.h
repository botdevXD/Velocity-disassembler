#pragma once
#include <exception>
#include <new>
#include <stdexcept>
#include <string>
#include <system_error>

namespace velocity_dism {

inline std::string failureText(const std::exception& e) {
    if (!dynamic_cast<const std::bad_alloc*>(&e) && !dynamic_cast<const std::length_error*>(&e) && !dynamic_cast<const std::system_error*>(&e)) return e.what();
    return sizeof(void*) == 4 ? "not enough memory. This is the 32-bit version, the 64-bit version can open larger programs" : "not enough memory";
}

}
