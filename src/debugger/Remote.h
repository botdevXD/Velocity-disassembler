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

bool afterCall(const Reader& read, const std::vector<Module>& modules, u64 to);

std::vector<Frame> walk(const Reader& read, const std::vector<Module>& modules, const Registers& now, size_t most);
std::optional<Frame> callerOf(const Reader& read, const std::vector<Module>& modules, const Registers& now);

namespace elf {

struct Headers {
    struct Part { u32 type = 0, flags = 0; u64 offset = 0, at = 0, stored = 0, size = 0; };
    bool x64 = true, interpreted = false, program = false;
    u32  stamp = 0;
    u64  bias = 0, base = 0, size = 0, entry = 0;
    u64  dynamic = 0, dynamicSize = 0, unwind = 0, unwindSize = 0;
    std::vector<Part> parts;
};
bool readHeaders(const Reader& read, u64 at, Headers& out);

Names readSymbols(const Reader& file, const Headers& h);
Names readDynamic(const Reader& read, const Headers& h);

using Entries = std::vector<std::pair<u64, u64>>;
Entries readUnwinds(const Reader& file, const Reader& read, const Headers& h);

struct Place {
    const Reader&              read;
    const std::vector<Module>& modules;
    std::function<const Entries&(const Module&)> unwinds;
};
std::vector<Frame> walk(const Place& in, const Registers& now, size_t most);
std::optional<Frame> callerOf(const Place& in, const Registers& now);
u64 functionAt(const Place& in, u64 address);

}

}
