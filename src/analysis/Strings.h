#pragma once
#include "analysis/Program.h"
#include "core/ThreadPool.h"
#include <string>
#include <vector>

namespace velocity_dism::analysis {

struct StringRef {
    u32  rva  = 0;
    u32  len  = 0;
    bool wide = false;
};

std::vector<StringRef> findStrings(const Program& prog, ThreadPool& pool);
std::string stringText(const Image& img, const StringRef& s, size_t maxLen = ~size_t(0));
std::vector<u32> filterStrings(const Image& img, const std::vector<StringRef>& all, const std::string& needle);

}
