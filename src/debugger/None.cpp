#include "debugger/Debugger.h"

namespace velocity_dism::debugger {

std::vector<Process> processes() { return {}; }
bool canDebug(bool) { return false; }

struct Debugger::Impl {
    Options                 options;
    std::vector<Breakpoint> points;
    int                     next = 1;
};

Debugger::Debugger() : d(std::make_unique<Impl>()) {}
Debugger::~Debugger() = default;

bool Debugger::start(const Launch&, std::string& err) { err = "the debugger only works on Windows"; return false; }
void Debugger::go(Go, u32, Ranges) {}
void Debugger::runTo(u64) {}
void Debugger::pause() {}
void Debugger::detach() {}
void Debugger::kill() {}

State Debugger::state() const { return State::None; }
u64   Debugger::changes() const { return 0; }
bool  Debugger::attached() const { return false; }
bool  Debugger::x64() const { return true; }
u32   Debugger::process() const { return 0; }
Stop  Debugger::stop() const { return {}; }
std::optional<u32> Debugger::exitCode() const { return std::nullopt; }

void    Debugger::setOptions(const Options& o) { d->options = o; }
Options Debugger::options() const { return d->options; }

std::vector<Thread> Debugger::threads() const { return {}; }
std::vector<Module> Debugger::modules() const { return {}; }
std::optional<Module> Debugger::program() const { return std::nullopt; }
void Debugger::setProgram(u64) {}
void Debugger::setIdentity(const Identity&) {}

std::optional<Registers> Debugger::registers(u32) const { return std::nullopt; }
bool Debugger::setRegister(u32, int, u64, std::string&) { return false; }
size_t Debugger::read(u64, void*, size_t) const { return 0; }
bool   Debugger::write(u64, const void*, size_t, std::string&) { return false; }
std::vector<Frame> Debugger::stack(u32, size_t) const { return {}; }
std::string Debugger::nameOf(u64) const { return {}; }
std::optional<Place> Debugger::placeOf(u64) const { return std::nullopt; }

int Debugger::add(const Place& at, Kind kind, int size, std::string&) {
    Breakpoint b;
    b.id = d->next++;
    b.at = at;
    b.kind = kind;
    b.size = size;
    d->points.push_back(b);
    return b.id;
}
void Debugger::remove(int id) { std::erase_if(d->points, [&](const Breakpoint& b) { return b.id == id; }); }
void Debugger::enable(int id, bool on) { for (Breakpoint& b : d->points) if (b.id == id) b.enabled = on; }
void Debugger::setBreakpoints(std::vector<Breakpoint> all) {
    for (Breakpoint& b : all) b.id = d->next++;
    d->points = std::move(all);
}
std::vector<Breakpoint> Debugger::breakpoints() const { return d->points; }

std::vector<std::string> Debugger::log(size_t) const { return {}; }
size_t Debugger::logged() const { return 0; }
void   Debugger::clearLog() {}

}
