#pragma once
#include "debugger/Debugger.h"
#include <functional>
#include <string>
#include <utility>
#include <vector>

namespace velocity_dism::debugger {

using Reader = std::function<size_t(u64 at, void* out, size_t n)>;

template <class T> bool take(const Reader& read, u64 at, T& out) { return read(at, &out, sizeof out) == sizeof out; }

struct Headers {
    bool x64 = true;
    u32  stamp = 0, size = 0, entry = 0;
    u32  exports = 0, exportsSize = 0;
    u32  unwind = 0, unwindSize = 0;
};
bool readHeaders(const Reader& read, u64 base, Headers& out);

using Names = std::vector<std::pair<u32, std::string>>;
Names readExports(const Reader& read, u64 base, const Headers& h);

const Module* moduleAt(const std::vector<Module>& all, u64 address);

std::vector<Frame> walk(const Reader& read, const std::vector<Module>& modules, const Registers& now, size_t most);
std::optional<Frame> callerOf(const Reader& read, const std::vector<Module>& modules, const Registers& now);

}
