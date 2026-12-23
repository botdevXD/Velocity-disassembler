#pragma once
#include "analysis/Program.h"
#include <map>
#include <set>
#include <string>
#include <vector>

namespace velocity_dism::decomp {

struct Tweaks {
    std::set<std::string>              plain;
    std::map<std::string, std::string> names;
};

struct Variable {
    std::string key;
    std::string own, shown;
    std::string where;
    bool        pointer = false;
};

std::string variableProblem(const analysis::Program& prog, const std::vector<Variable>& all, const std::string& key, const std::string& name);
bool        validVariable(const std::string& name);

struct Field {
    std::string var;
    i64  offset = 0;
    int  size = 0;
    bool fp = false;
    int  reads = 0, writes = 0;
};

struct Arg {
    std::string type, name;
    std::string where;
    std::string text;
};

struct Details {
    std::vector<Arg>      args;
    std::string           ret, retWhere;
    std::vector<Variable> vars;
    std::vector<Field>    fields;
};

class Decompiler {
public:
    explicit Decompiler(const analysis::Program& prog) : prog_(prog) {}
    std::string decompile(const analysis::Function& fn, const Tweaks& tweaks = {}, Details* details = nullptr, bool marked = false);

private:
    const analysis::Program& prog_;
};

}
