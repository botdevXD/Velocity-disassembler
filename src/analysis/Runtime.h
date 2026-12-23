#pragma once
#include "analysis/Program.h"
#include "core/ThreadPool.h"
#include <string>
#include <utility>
#include <vector>

namespace velocity_dism::analysis {

std::vector<std::pair<u32, std::string>> runtimeNames(const Program& prog, ThreadPool& pool);

}
