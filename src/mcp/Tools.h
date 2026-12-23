#pragma once
#include "analysis/Listing.h"
#include "analysis/Program.h"
#include "analysis/Search.h"
#include "analysis/Strings.h"
#include "core/Json.h"
#include "core/ThreadPool.h"
#include "decompiler/Decompiler.h"
#include <chrono>
#include <functional>
#include <memory>
#include <mutex>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

namespace velocity_dism::mcp {

struct Error : std::runtime_error { using std::runtime_error::runtime_error; };
struct Changed {};

struct Open {
    u64                        id;
    const Image&               image;
    const analysis::Program&   program;
    const analysis::Listing&   listing;
    ThreadPool&                pool;
    std::function<decomp::Tweaks(RVA)> tweaks;
};

struct Call {
    analysis::Search::Progress progress;
    std::atomic<bool>          cancelled{false};
    std::chrono::steady_clock::time_point end = std::chrono::steady_clock::now() + std::chrono::seconds(60);
    bool late() const { return std::chrono::steady_clock::now() > end; }
};

class Host {
public:
    struct State {
        bool        open = false, analyzing = false, dirty = false;
        std::string closed;
        std::string program, database;
        VA          base = 0, cursor = 0, function = 0;
    };
    struct Name { VA va; std::string name, variable; };

    virtual ~Host() = default;
    virtual void  read(Call& call, const std::function<void(const Open&)>& f) = 0;
    virtual State state() = 0;
    virtual std::vector<std::string> rename(const std::vector<Name>& names) = 0;
    virtual void  comment(const std::vector<std::pair<VA, std::string>>& comments) = 0;
    virtual std::string save(const std::string& path) = 0;
    virtual void  show(VA va) = 0;
};

class Tools {
public:
    explicit Tools(Host& host);
    ~Tools();
    const Json& list() const { return list_; }
    bool has(const std::string& name) const;
    Json call(const std::string& name, const Json& arguments, Call& call);

private:
    struct Tool;
    struct Impl;
    std::unique_ptr<Impl> impl_;
    Json                  list_;
};

}
