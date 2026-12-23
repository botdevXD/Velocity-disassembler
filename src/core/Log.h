#pragma once
#include <cstdio>
#include <mutex>
#include <string>

namespace velocity_dism {

enum class LogLevel { Error, Warn, Info, Debug };

class Log {
public:
    static Log& get() { static Log l; return l; }
    void setLevel(LogLevel l) { level_ = l; }
    LogLevel level() const { return level_; }

    template <class... Args>
    void line(LogLevel lvl, const char* tag, const char* fmt, Args... args) {
        if (static_cast<int>(lvl) > static_cast<int>(level_)) return;
        std::lock_guard<std::mutex> lk(mtx_);
        std::fprintf(stderr, "[%s] ", tag);
        std::fprintf(stderr, fmt, args...);
        std::fprintf(stderr, "\n");
    }

private:
    LogLevel   level_ = LogLevel::Info;
    std::mutex mtx_;
};

#define VELOCITY_DISM_ERR(...)  ::velocity_dism::Log::get().line(::velocity_dism::LogLevel::Error, "ERR ", __VA_ARGS__)
#define VELOCITY_DISM_WARN(...) ::velocity_dism::Log::get().line(::velocity_dism::LogLevel::Warn,  "WARN", __VA_ARGS__)
#define VELOCITY_DISM_INFO(...) ::velocity_dism::Log::get().line(::velocity_dism::LogLevel::Info,  "INFO", __VA_ARGS__)
#define VELOCITY_DISM_DBG(...)  ::velocity_dism::Log::get().line(::velocity_dism::LogLevel::Debug, "DBG ", __VA_ARGS__)

}
