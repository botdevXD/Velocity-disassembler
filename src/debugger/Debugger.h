#pragma once
#include "core/Types.h"
#include <memory>
#include <optional>
#include <string>
#include <utility>
#include <vector>

namespace velocity_dism::debugger {

enum class State : u8 { None, Running, Stopped };
enum class Why : u8 { None, System, Entry, Attached, Breakpoint, Watch, Step, RunTo, Pause, Exception, Code };
enum class StopAt : u8 { Entry, System, Nowhere };
enum class Kind : u8 { Code, Execute, Write, Access };
enum class Go : u8 { Continue, Swallow, Into, Over, Out };

inline constexpr int kIp = 16, kFlags = 17;
inline constexpr int kSp = 4, kBp = 5;

struct Identity {
    std::string file;
    u32         stamp = 0, size = 0;
};

struct Launch {
    std::wstring path, arguments, folder;
    u32          process = 0;
    Identity     program;
};

struct Options {
    StopAt stopAt = StopAt::Entry;
    bool   exceptions = true;
};

struct Place {
    std::string module;
    u64         rva = 0;
    bool operator==(const Place& o) const { return module == o.module && rva == o.rva; }
};

struct Breakpoint {
    int         id = 0;
    Place       at;
    Kind        kind = Kind::Code;
    int         size = 1;
    bool        enabled = true;
    u64         address = 0;
    u64         hits = 0;
    std::string problem;
};

struct Registers {
    bool x64 = true;
    u64  general[16] = {};
    u64  ip = 0;
    u32  flags = 0;
    u32  segments[6] = {};
    u8   vectors[16][16] = {};
};

struct Thread {
    u32         id = 0;
    u64         start = 0, block = 0, ip = 0;
    std::string name;
    bool        main = false, current = false;
};

struct Module {
    u64         base = 0, size = 0, entry = 0;
    std::string name, path;
    bool        x64 = true, program = false;
};

struct Frame {
    u64  ip = 0, sp = 0, slot = 0;
    bool guess = false;
};

struct Stop {
    Why         why = Why::None;
    u32         thread = 0;
    u64         address = 0;
    u32         code = 0;
    bool        last = false;
    int         breakpoint = 0;
    std::string text;
    u64         id = 0;
};

struct Process {
    u32         id = 0;
    std::string name, path;
    bool        x64 = true, here = true;
};
std::vector<Process> processes();
bool canDebug(bool x64);

class Debugger {
public:
    Debugger();
    ~Debugger();
    Debugger(const Debugger&) = delete;
    Debugger& operator=(const Debugger&) = delete;

    bool start(const Launch& what, std::string& err);
    using Ranges = std::vector<std::pair<u64, u64>>;
    void go(Go how, u32 thread = 0, Ranges line = {});
    void runTo(u64 address);
    void pause();
    void detach();
    void kill();

    State state() const;
    u64   changes() const;
    bool  attached() const;
    bool  x64() const;
    u32   process() const;
    Stop  stop() const;
    std::optional<u32> exitCode() const;

    void    setOptions(const Options& o);
    Options options() const;

    std::vector<Thread> threads() const;
    std::vector<Module> modules() const;
    std::optional<Module> program() const;
    void setProgram(u64 base);
    void setIdentity(const Identity& program);

    std::optional<Registers> registers(u32 thread) const;
    bool setRegister(u32 thread, int index, u64 value, std::string& err);
    size_t read(u64 at, void* out, size_t n) const;
    bool   write(u64 at, const void* from, size_t n, std::string& err);
    std::vector<Frame> stack(u32 thread, size_t most = 200) const;
    std::string nameOf(u64 address) const;
    std::optional<Place> placeOf(u64 address) const;

    int  add(const Place& at, Kind kind, int size, std::string& err);
    void remove(int id);
    void enable(int id, bool on);
    void setBreakpoints(std::vector<Breakpoint> all);
    std::vector<Breakpoint> breakpoints() const;

    std::vector<std::string> log(size_t from) const;
    size_t logged() const;
    void   clearLog();
    bool   console() const;
    void   type(const std::string& line);

    struct Impl;

private:
    std::unique_ptr<Impl> d;
};

}
