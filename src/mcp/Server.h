#pragma once
#include "mcp/Http.h"
#include "mcp/Tools.h"
#include <map>
#include <memory>
#include <mutex>
#include <string>

namespace velocity_dism::mcp {

inline constexpr int kFirstPort = 13337;

class Server {
public:
    explicit Server(Host& host) : tools_(host) {}
    ~Server() { stop(); }
    bool start(int port, std::string& err);
    void stop();
    int  port() const { return http_.port(); }
    std::string address() const { return "http://127.0.0.1:" + std::to_string(port()) + "/mcp"; }
    static std::string addressFor(int port) { return "http://127.0.0.1:" + std::to_string(port) + "/mcp"; }

private:
    Response handle(const Request& r);
    std::optional<Json> message(const Json& m, const std::string& session);
    Json callTool(const Json& params, const std::string& key);

    Tools      tools_;
    std::mutex mtx_;
    std::map<std::string, std::shared_ptr<Call>> calls_;
    HttpServer http_;
};

}
