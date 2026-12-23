#pragma once
#include <atomic>
#include <functional>
#include <list>
#include <map>
#include <mutex>
#include <string>
#include <thread>
#include <utility>
#include <vector>

namespace velocity_dism::mcp {

struct Request {
    std::string method, path;
    std::map<std::string, std::string> headers;
    std::string body;
    const std::string& header(const std::string& name) const;
};

struct Response {
    int         status = 200;
    std::string type = "application/json", body;
    std::vector<std::pair<std::string, std::string>> headers;
};

class HttpServer {
public:
    using Handler = std::function<Response(const Request&)>;

    ~HttpServer() { stop(); }
    bool start(int port, Handler handler, std::string& err);
    void stop();
    int  port() const { return port_; }

private:
    struct Client { std::thread thread; std::atomic<bool> done{false}; };
    void listen();
    void serve(std::uintptr_t socket);
    bool stopping() const { return stop_.load(); }

    Handler             handler_;
    std::uintptr_t      socket_ = 0;
    int                 port_ = 0;
    std::atomic<bool>   stop_{false};
    std::thread         thread_;
    std::list<Client>   clients_;
};

}
