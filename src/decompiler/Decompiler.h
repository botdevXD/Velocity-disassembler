#pragma once
#include "analysis/Program.h"
#include <atomic>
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
    std::vector<std::pair<VA, u32>> places;
    std::vector<VA>       rows;
};

class Decompiler {
public:
    static constexpr size_t kLarge = 6000;

    explicit Decompiler(const analysis::Program& prog, const std::atomic<bool>* stop = nullptr) : prog_(prog), stop_(stop) {}
    std::string decompile(const analysis::Function& fn, const Tweaks& tweaks = {}, Details* details = nullptr, bool marked = false);

private:
    const analysis::Program& prog_;
    const std::atomic<bool>* stop_;
};

}
