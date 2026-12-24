#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <arpa/inet.h>
#include <cerrno>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>
#endif
#include "mcp/Http.h"
#include <algorithm>
#include <cctype>
#include <charconv>
#include <chrono>
#include <cstring>
#include <memory>

namespace velocity_dism::mcp {

#ifdef _WIN32

static constexpr int kSend = 0, kOnlySend = SD_SEND;
static int  lastError() { return WSAGetLastError(); }
static int  waitFor(SOCKET s, int ms) { WSAPOLLFD p{s, POLLRDNORM, 0}; return WSAPoll(&p, 1, ms); }
static bool isTaken(int why) { return why == WSAEADDRINUSE || why == WSAEACCES; }
static bool startSockets(std::string& err) {
    static const int ready = [] { WSADATA d; return WSAStartup(MAKEWORD(2, 2), &d); }();
    if (ready) err = "Windows Sockets do not start (error " + std::to_string(ready) + ")";
    return !ready;
}

#else

using SOCKET = int;
static constexpr SOCKET INVALID_SOCKET = -1;
static constexpr int kSend = MSG_NOSIGNAL, kOnlySend = SHUT_WR;
static int  closesocket(SOCKET s) { return close(s); }
static int  lastError() { return errno; }
static int  waitFor(SOCKET s, int ms) { pollfd p{s, POLLIN, 0}; return poll(&p, 1, ms); }
static bool isTaken(int why) { return why == EADDRINUSE || why == EACCES; }
static bool startSockets(std::string&) { return true; }

#endif

static constexpr size_t kMostHead = 64 << 10, kMostBody = 16 << 20, kMostClients = 64;
static constexpr auto   kIdle = std::chrono::minutes(5);

const std::string& Request::header(const std::string& name) const {
    static const std::string none;
    const auto it = headers.find(name);
    return it == headers.end() ? none : it->second;
}

static std::string lower(std::string s) {
    for (char& c : s) c = (char)std::tolower((unsigned char)c);
    return s;
}

static std::string trimmed(const std::string& s) {
    const size_t a = s.find_first_not_of(" \t"), b = s.find_last_not_of(" \t");
    return a == std::string::npos ? "" : s.substr(a, b - a + 1);
}

static bool isThisComputer(const std::string& host) {
    std::string h = lower(host);
    if (const size_t c = h.rfind(':'); c != std::string::npos && h.find(']', c) == std::string::npos) h.resize(c);
    return h == "127.0.0.1" || h == "localhost" || h == "[::1]";
}

static const char* statusText(int s) {
    switch (s) {
        case 200: return "OK";
        case 202: return "Accepted";
        case 400: return "Bad Request";
        case 403: return "Forbidden";
        case 404: return "Not Found";
        case 405: return "Method Not Allowed";
        case 413: return "Content Too Large";
        case 431: return "Request Header Fields Too Large";
        default:  return "Error";
    }
}

namespace {
class Connection {
public:
    Connection(SOCKET s, const std::atomic<bool>& stop) : s_(s), stop_(stop) {}

    bool until(const char* end, size_t most, std::string& out) {
        for (;;) {
            if (const size_t at = in_.find(end); at != std::string::npos) { const size_t n = at + std::strlen(end); out = in_.substr(0, n); in_.erase(0, n); return true; }
            if (in_.size() > most) { tooLong = true; return false; }
            if (!more()) return false;
        }
    }
    bool exactly(size_t n, std::string& out) {
        while (in_.size() < n) if (!more()) return false;
        out.append(in_, 0, n);
        in_.erase(0, n);
        return true;
    }
    bool send(const std::string& s) {
        for (size_t at = 0; at < s.size();) {
            const int n = (int)::send(s_, s.data() + at, (int)std::min<size_t>(s.size() - at, 1 << 20), kSend);
            if (n <= 0) return false;
            at += (size_t)n;
        }
        return true;
    }
    void finish() {
        shutdown(s_, kOnlySend);
        in_.clear();
        for (int i = 0; i < 20 && ready(100); ++i) { char b[4096]; if (recv(s_, b, sizeof b, 0) <= 0) break; }
    }
    bool tooLong = false;

private:
    bool ready(int ms) const { return waitFor(s_, ms) != 0; }
    bool more() {
        const auto from = std::chrono::steady_clock::now();
        while (!ready(100)) if (stop_ || std::chrono::steady_clock::now() - from > kIdle) return false;
        char b[16384];
        const int n = (int)recv(s_, b, sizeof b, 0);
        if (n > 0) in_.append(b, (size_t)n);
        return n > 0;
    }
    SOCKET s_;
    const std::atomic<bool>& stop_;
    std::string in_;
};
}

static bool readBody(Connection& c, const Request& r, std::string& body, int& status) {
    status = 400;
    if (lower(r.header("transfer-encoding")).find("chunked") != std::string::npos) {
        for (;;) {
            std::string line, end;
            if (!c.until("\r\n", 1024, line)) return false;
            unsigned long long n = 0;
            const auto parsed = std::from_chars(line.data(), line.data() + line.size(), n, 16);
            if (parsed.ec != std::errc()) return false;
            if (n > kMostBody - body.size()) { status = 413; return false; }
            if (!n) { do if (!c.until("\r\n", 8192, line)) return false; while (line != "\r\n"); return true; }
            if (!c.exactly((size_t)n, body) || !c.exactly(2, end)) return false;
        }
    }
    const std::string& length = r.header("content-length");
    if (length.empty()) return true;
    unsigned long long n = 0;
    const auto parsed = std::from_chars(length.data(), length.data() + length.size(), n);
    if (parsed.ec != std::errc() || parsed.ptr != length.data() + length.size()) return false;
    if (n > kMostBody) { status = 413; return false; }
    return c.exactly((size_t)n, body);
}

static bool answer(Connection& c, const Response& r, bool keep) {
    std::string s = "HTTP/1.1 " + std::to_string(r.status) + " " + statusText(r.status) + "\r\nContent-Length: " + std::to_string(r.body.size()) + "\r\n";
    if (!r.body.empty()) s += "Content-Type: " + r.type + "\r\n";
    for (const auto& [name, value] : r.headers) s += name + ": " + value + "\r\n";
    s += keep ? "Connection: keep-alive\r\n\r\n" : "Connection: close\r\n\r\n";
    return c.send(s + r.body) && keep;
}

static Response plain(int status, const char* text) { return {status, "text/plain", text, {}}; }

void HttpServer::serve(std::uintptr_t socket) {
    Connection c((SOCKET)socket, stop_);
    for (bool keep = true; keep && !stopping();) {
        std::string head;
        if (!c.until("\r\n\r\n", kMostHead, head)) {
            if (c.tooLong) answer(c, plain(431, "Too long"), false);
            break;
        }
        Request r;
        const size_t first = head.find("\r\n"), a = head.find(' '), b = head.find(' ', a + 1);
        if (a == std::string::npos || b == std::string::npos || b > first || head.compare(b + 1, 7, "HTTP/1.") != 0) { answer(c, plain(400, "Not HTTP"), false); break; }
        r.method = head.substr(0, a);
        r.path = head.substr(a + 1, b - a - 1);
        r.path = r.path.substr(0, r.path.find('?'));
        for (size_t at = first + 2; at + 2 < head.size();) {
            const size_t end = head.find("\r\n", at), colon = head.find(':', at);
            if (colon < end) r.headers[lower(head.substr(at, colon - at))] = trimmed(head.substr(colon + 1, end - colon - 1));
            at = end + 2;
        }
        const std::string wants = lower(r.header("connection"));
        keep = head.compare(b + 1, 8, "HTTP/1.0") == 0 ? wants == "keep-alive" : wants != "close";
        const std::string& origin = r.header("origin");
        if (!isThisComputer(r.header("host")) || (!origin.empty() && !isThisComputer(origin.substr(std::min(origin.size(), origin.find("://") == std::string::npos ? 0 : origin.find("://") + 3))))) {
            answer(c, plain(403, "Only for programs on this computer"), false);
            break;
        }
        if (lower(r.header("expect")) == "100-continue" && !c.send("HTTP/1.1 100 Continue\r\n\r\n")) break;
        int status = 400;
        if (!readBody(c, r, r.body, status)) { answer(c, plain(status, status == 413 ? "Too long" : "Bad request"), false); break; }
        keep = answer(c, handler_(r), keep && !stopping());
    }
    c.finish();
    const linger hard{1, 0};
    setsockopt((SOCKET)socket, SOL_SOCKET, SO_LINGER, (const char*)&hard, sizeof hard);
    closesocket((SOCKET)socket);
}

template <class Address>
static int open(const Address& at, SOCKET& s) {
    const int family = ((const sockaddr&)at).sa_family;
    s = ::socket(family, SOCK_STREAM, IPPROTO_TCP);
    if (s == INVALID_SOCKET) return lastError();
    const int alone = 1, only6 = 0;
#ifdef _WIN32
    constexpr int kAlone = SO_EXCLUSIVEADDRUSE;
#else
    constexpr int kAlone = SO_REUSEADDR;
#endif
    setsockopt(s, SOL_SOCKET, kAlone, (const char*)&alone, sizeof alone);
    if (family == AF_INET6) setsockopt(s, IPPROTO_IPV6, IPV6_V6ONLY, (const char*)&only6, sizeof only6);
    if (!bind(s, (const sockaddr*)&at, sizeof at)) return 0;
    const int why = lastError();
    closesocket(s);
    return why;
}

static int openLocal(int port, SOCKET& s) {
    sockaddr_in at{};
    at.sin_family = AF_INET;
    at.sin_port = htons((unsigned short)port);
    sockaddr_in6 at6{};
    at6.sin6_family = AF_INET6;
    at6.sin6_port = at.sin_port;
    for (const bool six : {false, true}) {
        const int why = six ? open(at6, s) : open(at, s);
        if (!why) closesocket(s);
        else if (isTaken(why)) return why;
    }
    at.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    return open(at, s);
}

bool HttpServer::start(int port, Handler handler, std::string& err) {
    stop();
    if (!startSockets(err)) return false;
    int why = 0;
    for (int p = port; p > 0 && p <= 65535; ++p) {
        SOCKET s;
        why = openLocal(p, s);
        if (!why && !::listen(s, SOMAXCONN)) {
            socket_ = s;
            port_ = p;
            handler_ = std::move(handler);
            stop_ = false;
            thread_ = std::thread([this] { listen(); });
            return true;
        }
        if (!why) { why = lastError(); closesocket(s); }
        if (!isTaken(why)) break;
    }
    err = isTaken(why) ? "No port from " + std::to_string(port) + " up is free" : "The port cannot be opened (error " + std::to_string(why) + ")";
    return false;
}

void HttpServer::listen() {
    while (!stopping()) {
        clients_.remove_if([](Client& c) { if (!c.done) return false; c.thread.join(); return true; });
        if (waitFor((SOCKET)socket_, 100) <= 0) continue;
        const SOCKET s = accept((SOCKET)socket_, nullptr, nullptr);
        if (s == INVALID_SOCKET) continue;
        if (clients_.size() >= kMostClients) { closesocket(s); continue; }
        const int now = 1;
        setsockopt(s, IPPROTO_TCP, TCP_NODELAY, (const char*)&now, sizeof now);
        Client& c = clients_.emplace_back();
        try {
            c.thread = std::thread([this, s, &c] { serve(s); c.done = true; });
        } catch (const std::exception&) {
            closesocket(s);
            clients_.pop_back();
        }
    }
    for (Client& c : clients_) c.thread.join();
    clients_.clear();
}

void HttpServer::stop() {
    if (!port_) return;
    stop_ = true;
    thread_.join();
    closesocket((SOCKET)socket_);
    port_ = 0;
}

}
