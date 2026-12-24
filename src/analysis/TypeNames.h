#pragma once
#include "analysis/Program.h"
#include "core/ThreadPool.h"
#include <string>
#include <vector>

namespace velocity_dism::analysis {

struct TypeName {
    enum Kind : u8 { Table, Type, Locator, Hierarchy, Bases, Base, Thrown, Catchable, Text, Kinds };
    u32         rva  = 0;
    Kind        kind = Kinds;
    std::string type;
    std::string note;
};

std::string           thrownType(const std::string& symbol);
const char*           kindText(TypeName::Kind kind, bool mac);
std::string           wholeName(const TypeName& t, bool mac);
std::vector<TypeName> typeNames(const Program& prog, ThreadPool& pool);
std::vector<u32>      filterTypeNames(const Program& prog, const std::vector<TypeName>& all, const std::string& words, ThreadPool& pool);

}
