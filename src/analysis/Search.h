#pragma once
#include "analysis/Listing.h"
#include "analysis/Program.h"
#include "core/ThreadPool.h"
#include <atomic>
#include <functional>
#include <optional>
#include <regex>
#include <string>
#include <utility>
#include <vector>

namespace velocity_dism::analysis {

struct Query {
    enum class Kind { Code, Data, Explored, Unexplored, NoFunction, Text, Value, Bytes };
    Kind kind = Kind::Code;

    std::string text;
    bool matchCase = false, wholeWord = false, regex = false;

    u64  value = 0;
    bool constants = true, offsets = true, data = true;

    std::vector<u8> bytes, mask;
};

std::string parseBytes(const std::string& text, bool wide, Query& q);
std::string bytesText(const Query& q);
bool parseValue(const std::string& text, bool decimal, u64& v);
bool sameValue(u64 v, u64 held, int bits);

class TextMatcher {
public:
    explicit TextMatcher(const Query& q);
    std::optional<std::pair<int, int>> find(const std::string& line, size_t from = 0) const;

private:
    std::vector<std::string> needles_;
    bool        matchCase_, wholeWord_;
    std::optional<std::regex> regex_;
};

class Search {
public:
    struct Hit {
        i64 row = 0;
        u32 rva = 0;
        int from = 0, to = 0;
        bool operator==(const Hit& o) const { return row == o.row && rva == o.rva && from == o.from && to == o.to; }
    };
    struct Progress {
        std::atomic<bool>  stop{false};
        std::atomic<float> done{0};
    };

    Search(const Program& prog, const Listing& list, ThreadPool& pool) : prog_(prog), list_(list), pool_(pool) {}
    void setRows(std::function<std::string(i64)> f) { rows_ = std::move(f); }

    std::optional<Hit> next(const Query& q, const Hit& at, bool up, Progress& p, bool& wrapped) const;
    std::vector<Hit> all(const Query& q, size_t most, Progress& p) const;

private:
    struct Area { u32 from, to; };
    std::vector<Area> areas() const;

    const Program& prog_;
    const Listing& list_;
    ThreadPool&    pool_;
    std::function<std::string(i64)> rows_;
};

ZydisRegister registerNamed(const std::string& name);
bool sameRegister(ZydisRegister a, ZydisRegister b, bool is64);

struct RegisterTrace {
    std::vector<VA> at;
    bool open = false;
};
RegisterTrace traceRegister(const Program& prog, const Function& fn, VA at, ZydisRegister reg, bool definition);

struct RegisterEffect { bool reads = false, writes = false, replaces = false; };
RegisterEffect registerEffect(const Program& prog, const Function& fn, const disasm::Instruction& in, ZydisRegister reg);

}
