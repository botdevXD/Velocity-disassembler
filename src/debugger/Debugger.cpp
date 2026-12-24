#include "debugger/Core.h"
#include <algorithm>
#include <cstdio>

namespace velocity_dism::debugger {

std::string lower(std::string s) {
    for (char& c : s) if (c >= 'A' && c <= 'Z') c += 32;
    return s;
}

std::string fileOf(const std::string& path) { return path.substr(path.find_last_of("\\/") + 1); }

std::string hex(u64 v) {
    char b[24];
    std::snprintf(b, sizeof b, "%llX", (unsigned long long)v);
    return b;
}

bool Task::inside(u64 at) const { return std::any_of(line.begin(), line.end(), [&](const auto& r) { return at >= r.first && at < r.second; }); }

void Debugger::Impl::note(const std::string& s) {
    if (lines.size() >= 20000) { lines.erase(lines.begin(), lines.begin() + 5000); dropped += 5000; }
    lines.push_back(s);
    ++changes;
}

size_t Debugger::Impl::read(u64 at, void* out, size_t n) const {
    const size_t got = rawRead(at, out, n);
    for (auto it = planted.lower_bound(at); it != planted.end() && it->first < at + got; ++it)
        if (!lifted(it->first)) ((u8*)out)[it->first - at] = it->second;
    return got;
}

std::string Debugger::Impl::where(u64 address) const {
    const Module* m = moduleAt(modules, address);
    return m ? m->name + "+" + hex(address - m->base) : hex(address);
}

const Module* Debugger::Impl::programModule() const {
    for (const Module& m : modules) if (m.program) return &m;
    return nullptr;
}

void Debugger::Impl::pickProgram() {
    Module* best = nullptr;
    int score = 0;
    for (Module& m : modules) {
        m.program = false;
        int s = 0;
        if (m.base == chosen) s = 4;
        else if (identity.size && same(m)) s = 3;
        else if (!identity.file.empty() && lower(m.name) == lower(identity.file)) s = 2;
        if (s > score) { score = s; best = &m; }
    }
    if (best) best->program = true;
    resolve();
}

void Debugger::Impl::resolve() {
    for (Breakpoint& b : points) {
        u64 address = 0;
        if (b.at.module == "*") address = b.at.rva;
        else
            for (const Module& m : modules)
                if (b.at.module.empty() ? m.program : lower(m.name) == lower(b.at.module)) { address = b.at.rva < m.size ? m.base + b.at.rva : 0; break; }
        if (address != b.address) b.problem.clear();
        b.address = live ? address : 0;
    }
    replant();
    if (live) arm(watches());
    ++changes;
}

void Debugger::Impl::replant() {
    if (!live) { planted.clear(); return; }
    std::map<u64, Breakpoint*> want;
    const auto collect = [&] {
        want.clear();
        for (Breakpoint& b : points) if (b.enabled && b.kind == Kind::Code && b.address) want[b.address] = &b;
        for (const Temp& t : temps) want.try_emplace(t.address, nullptr);
        if (hook) want.try_emplace(hook, nullptr);
    };
    collect();
    if (want.size() == planted.size() && std::equal(want.begin(), want.end(), planted.begin(), [](const auto& a, const auto& b) { return a.first == b.first; })) return;
    quiet();
    collect();
    for (auto it = planted.begin(); it != planted.end();) {
        if (want.count(it->first)) { ++it; continue; }
        if (!lifted(it->first)) rawWrite(it->first, &it->second, 1);
        removed.insert(it->first);
        it = planted.erase(it);
    }
    for (const auto& [at, b] : want) {
        if (planted.count(at)) continue;
        u8 old = 0;
        const u8 stopByte = 0xCC;
        if (rawRead(at, &old, 1) != 1 || (!lifted(at) && !rawWrite(at, &stopByte, 1))) { if (b) b->problem = "Can't write to this address"; continue; }
        if (b) b->problem.clear();
        planted[at] = old;
        removed.erase(at);
    }
}

std::vector<Breakpoint*> Debugger::Impl::watches() {
    std::vector<Breakpoint*> out;
    for (Breakpoint& b : points) if (b.enabled && b.kind != Kind::Code && b.address && out.size() < 4) out.push_back(&b);
    return out;
}

bool Debugger::Impl::instructionAt(u64 at, disasm::Instruction& insn) const {
    u8 b[16] = {};
    const size_t n = read(at, b, sizeof b);
    return n && disasm::Disassembler(x64 ? Bitness::Bits64 : Bitness::Bits32).decode(at, b, n, insn);
}

bool Debugger::Impl::repeats(const disasm::Instruction& i) {
    if (i.category != ZYDIS_CATEGORY_STRINGOP) return false;
    for (int k = 0; k < i.length; ++k) {
        if (i.bytes[k] == 0xF2 || i.bytes[k] == 0xF3) return true;
        if (i.bytes[k] != 0x66 && i.bytes[k] != 0x67 && (i.bytes[k] & 0xF0) != 0x40) return false;
    }
    return false;
}

bool Debugger::Impl::leavesProgram(const disasm::Instruction& i) {
    return i.category == ZYDIS_CATEGORY_SYSCALL || i.category == ZYDIS_CATEGORY_INTERRUPT || i.mnemonic == ZYDIS_MNEMONIC_SYSENTER || i.bytes[0] == 0xEA ||
           (i.length >= 6 && ((i.bytes[0] == 0x64 && i.bytes[1] == 0xFF && i.bytes[2] == 0x15) || (i.bytes[0] == 0x65 && i.bytes[1] == 0xFF)));
}

bool Debugger::Impl::pushesFlags(const disasm::Instruction& i) { return i.mnemonic == ZYDIS_MNEMONIC_PUSHF || i.mnemonic == ZYDIS_MNEMONIC_PUSHFD || i.mnemonic == ZYDIS_MNEMONIC_PUSHFQ; }

void Debugger::Impl::forget() {
    for (auto& [id, t] : tasks) {
        if (t.stepping || t.tracing) cancelStep(id, t);
        t.stepping = t.tracing = t.pushed = false;
        t.line.clear();
    }
    temps.clear();
    replant();
}

void Debugger::Impl::prepareStep(u32 id) {
    Task& t = tasks[id];
    disasm::Instruction insn;
    t.pushed = instructionAt(spot(id).ip, insn) && pushesFlags(insn);
    t.stepping = true;
    beginStep(id, t);
}

void Debugger::Impl::stepOver(u32 id, bool trace) {
    const Spot at = spot(id);
    disasm::Instruction insn;
    if (instructionAt(at.ip, insn) && (insn.isCall() || repeats(insn))) {
        temps.push_back({at.ip + insn.length, id, at.sp, Why::Step, trace});
        replant();
    } else prepareStep(id);
}

void Debugger::Impl::lineOn(u32 id) { if (tasks[id].how == Go::Over) stepOver(id, false); else prepareStep(id); }

void Debugger::Impl::traceOn(u32 id) {
    Task& t = tasks[id];
    disasm::Instruction insn;
    t.tracing = true;
    if (instructionAt(spot(id).ip, insn) && insn.isReturn()) { t.tracing = false; prepareStep(id); return; }
    stepOver(id, true);
}

void Debugger::Impl::prepare(const Command& c) {
    const u32 id = tasks.count(c.thread) ? c.thread : stop.thread;
    for (const u32 k : {stop.thread, id}) {
        const auto t = tasks.find(k);
        if (t == tasks.end()) continue;
        const u64 ip = spot(k).ip;
        t->second.skip = (k == id || ip == stop.address) && planted.count(ip) && !waits(k) ? ip : 0;
        for (const Breakpoint* b : watches()) if (b->kind == Kind::Execute && b->address == ip) passOver(k);
    }
    const auto it = tasks.find(id);
    if (it == tasks.end()) return;
    if (c.to) {
        temps.push_back({c.to, 0, 0, Why::RunTo, false});
        replant();
        return;
    }
    Task& t = it->second;
    t.how = c.go;
    t.line = c.line;
    switch (c.go) {
        case Go::Into: prepareStep(id); break;
        case Go::Over: stepOver(id, false); break;
        case Go::Out: {
            const auto r = registersOf(id);
            const auto up = r ? caller(*r) : std::nullopt;
            if (up) { temps.push_back({up->ip, id, up->slot + 1, Why::Step, false}); replant(); }
            else traceOn(id);
            break;
        }
        default: break;
    }
}

void Debugger::Impl::disarm() {
    forget();
    hook = 0;
    for (Breakpoint& b : points) b.address = 0;
    replant();
    arm({});
}

Debugger::Impl::Command Debugger::Impl::stopHere(Lock& lock, Stop s) {
    quiet();
    refresh();
    forget();
    wantPause = false;
    s.id = ++stops;
    stop = s;
    state = State::Stopped;
    ++changes;
    ready.notify_all();
    command.reset();
    idle(lock);
    Command c = command.value_or(Command{});
    command.reset();
    if (wantKill) finish();
    else if (wantDetach) disarm();
    else prepare(c);
    state = State::Running;
    ++changes;
    return c;
}

bool Debugger::Impl::arrived(u32 id, Task& t, u64 at, Stop& s, Lock& lock) {
    const u64 sp = spot(id).sp;
    for (size_t i = 0; i < temps.size(); ++i) {
        const Temp hit = temps[i];
        if (hit.address != at || (hit.thread && hit.thread != id) || (hit.sp && sp < hit.sp)) continue;
        temps.erase(temps.begin() + i);
        replant();
        if (hit.trace && t.tracing) {
            if (planted.count(at)) t.skip = at;
            traceOn(id);
            return true;
        }
        if (hit.why == Why::Step && t.inside(at) && !planted.count(at)) { lineOn(id); return true; }
        s.why = hit.why;
        stopHere(lock, s);
        return true;
    }
    for (Breakpoint& b : points)
        if (b.enabled && b.kind == Kind::Code && b.address == at) {
            ++b.hits;
            s.why = Why::Breakpoint;
            s.breakpoint = b.id;
            stopHere(lock, s);
            return true;
        }
    return false;
}

bool Debugger::Impl::watched(u32 id, u64 six, Stop& s, Lock& lock) {
    const auto all = watches();
    for (size_t i = 0; i < all.size(); ++i)
        if (six >> i & 1) {
            Breakpoint& b = *all[i];
            ++b.hits;
            s.why = b.kind == Kind::Execute ? Why::Breakpoint : Why::Watch;
            s.breakpoint = b.id;
            if (b.kind != Kind::Execute) s.text = std::string(b.kind == Kind::Write ? "written " : "read or written ") + where(b.address);
            const u64 at = b.kind == Kind::Execute ? b.address : 0;
            stopHere(lock, s);
            if (at && tasks.count(id) && spot(id).ip == at) passOver(id);
            return true;
        }
    return false;
}

bool Debugger::Impl::stepDone(u32 id, Task& t, Stop& s, Lock& lock) {
    if (!t.stepping) return false;
    t.stepping = false;
    const u64 ip = spot(id).ip;
    if (t.tracing) {
        if (planted.count(ip)) t.skip = ip;
        traceOn(id);
        return true;
    }
    if (t.inside(ip)) { lineOn(id); return true; }
    s.why = Why::Step;
    stopHere(lock, s);
    return true;
}

void Debugger::Impl::unpush(Task& t, u64 sp) {
    if (!std::exchange(t.pushed, false)) return;
    u32 saved = 0;
    if (rawRead(sp, &saved, 4) == 4) { saved &= ~kTrap; rawWrite(sp, &saved, 4); }
}

void Debugger::Impl::ended() {
    live = false;
    tasks.clear();
    modules.clear();
    exports.clear();
    planted.clear();
    removed.clear();
    temps.clear();
    hook = 0;
    command.reset();
    wantPause = wantKill = wantDetach = false;
    chosen = 0;
    state = State::None;
    for (Breakpoint& b : points) b.address = 0;
    ++changes;
    ready.notify_all();
}

Debugger::Debugger() : d(Impl::create()) {}

Debugger::~Debugger() {
    if (attached()) detach(); else kill();
    if (d->worker.joinable()) d->worker.join();
}

bool Debugger::start(const Launch& what, std::string& err) {
    if (state() != State::None) { err = "A program is being debugged already"; return false; }
    if (d->worker.joinable()) d->worker.join();
    std::unique_lock<std::mutex> lock(d->mutex);
    d->identity = what.program;
    d->isAttached = what.process != 0;
    d->exit.reset();
    d->stop = {};
    d->stops = 0;
    d->began = {};
    d->worker = std::thread([this, what] { d->run(what); });
    d->ready.wait(lock, [&] { return d->began.done; });
    err = d->began.err;
    return err.empty();
}

void Debugger::go(Go how, u32 thread, Ranges line) {
    std::lock_guard<std::mutex> lock(d->mutex);
    if (d->state != State::Stopped || d->busy()) return;
    d->command = Impl::Command{how, thread, 0, std::move(line)};
    ++d->changes;
    d->nudge();
}

void Debugger::runTo(u64 address) {
    std::lock_guard<std::mutex> lock(d->mutex);
    if (d->state != State::Stopped || d->busy()) return;
    d->command = Impl::Command{Go::Continue, 0, address, {}};
    ++d->changes;
    d->nudge();
}

void Debugger::pause() {
    std::lock_guard<std::mutex> lock(d->mutex);
    if (d->state != State::Running && !(d->state == State::Stopped && d->command)) return;
    d->wantPause = true;
    d->nudge();
}

void Debugger::detach() {
    std::lock_guard<std::mutex> lock(d->mutex);
    if (d->state == State::None) return;
    d->wantDetach = true;
    ++d->changes;
    d->nudge();
}

void Debugger::kill() {
    std::lock_guard<std::mutex> lock(d->mutex);
    if (d->state == State::None) return;
    d->wantKill = true;
    ++d->changes;
    d->nudge();
}

State Debugger::state() const { std::lock_guard<std::mutex> lock(d->mutex); return d->state == State::Stopped && d->busy() ? State::Running : d->state; }
u64   Debugger::changes() const { std::lock_guard<std::mutex> lock(d->mutex); return d->changes; }
bool  Debugger::attached() const { std::lock_guard<std::mutex> lock(d->mutex); return d->isAttached; }
bool  Debugger::x64() const { std::lock_guard<std::mutex> lock(d->mutex); return d->x64; }
u32   Debugger::process() const { std::lock_guard<std::mutex> lock(d->mutex); return d->state == State::None ? 0 : d->pid; }
Stop  Debugger::stop() const { std::lock_guard<std::mutex> lock(d->mutex); return d->stop; }
std::optional<u32> Debugger::exitCode() const { std::lock_guard<std::mutex> lock(d->mutex); return d->exit; }

void Debugger::setOptions(const Options& o) { std::lock_guard<std::mutex> lock(d->mutex); d->options = o; }
Options Debugger::options() const { std::lock_guard<std::mutex> lock(d->mutex); return d->options; }

std::vector<Thread> Debugger::threads() const {
    std::unique_lock<std::mutex> lock(d->mutex);
    std::vector<Thread> out;
    d->onWorker(lock, [&] { out = d->threadsNow(); });
    return out;
}

std::vector<Module> Debugger::modules() const { std::lock_guard<std::mutex> lock(d->mutex); return d->modules; }

std::optional<Module> Debugger::program() const {
    std::lock_guard<std::mutex> lock(d->mutex);
    const Module* m = d->programModule();
    return m ? std::optional<Module>(*m) : std::nullopt;
}

void Debugger::setProgram(u64 base) {
    std::unique_lock<std::mutex> lock(d->mutex);
    d->chosen = base;
    d->onWorker(lock, [&] { d->pickProgram(); });
}

void Debugger::setIdentity(const Identity& program) {
    std::unique_lock<std::mutex> lock(d->mutex);
    d->identity = program;
    d->chosen = 0;
    d->onWorker(lock, [&] { if (d->live) d->pickProgram(); });
}

std::optional<Registers> Debugger::registers(u32 thread) const {
    std::unique_lock<std::mutex> lock(d->mutex);
    std::optional<Registers> out;
    d->onWorker(lock, [&] { if (d->state == State::Stopped && !d->busy()) out = d->registersOf(thread); });
    return out;
}

bool Debugger::setRegister(u32 thread, int index, u64 value, std::string& err) {
    std::unique_lock<std::mutex> lock(d->mutex);
    bool ok = false;
    d->onWorker(lock, [&] {
        if (d->state != State::Stopped || d->busy() || !d->tasks.count(thread)) { err = "The program has to be stopped for that"; return; }
        if (!d->x64 && ((index < 16 && index > 7) || value > 0xFFFFFFFFull)) { err = "That doesn't fit into a 32-bit register"; return; }
        ok = index >= 0 && index <= kFlags && d->change(thread, index, value, err);
        if (!ok) { if (err.empty()) err = "Can't change it: " + d->lastError(); return; }
        if (index == kIp && thread == d->stop.thread) d->stop.address = value;
        ++d->changes;
    });
    return ok;
}

size_t Debugger::read(u64 at, void* out, size_t n) const {
    std::lock_guard<std::mutex> lock(d->mutex);
    return d->read(at, out, n);
}

bool Debugger::write(u64 at, const void* from, size_t n, std::string& err) {
    std::unique_lock<std::mutex> lock(d->mutex);
    bool ok = false;
    d->onWorker(lock, [&] {
        if (!d->live) { err = "Nothing is being debugged"; return; }
        std::vector<u8> data((const u8*)from, (const u8*)from + n);
        std::vector<std::pair<u64, u8>> under;
        for (auto it = d->planted.lower_bound(at); it != d->planted.end() && it->first < at + n; ++it) {
            under.push_back({it->first, data[(size_t)(it->first - at)]});
            if (!d->lifted(it->first)) data[(size_t)(it->first - at)] = 0xCC;
        }
        if (!d->rawWrite(at, data.data(), n)) { err = "Can't write there: " + d->lastError(); return; }
        for (const auto& [where, byte] : under) d->planted[where] = byte;
        ++d->changes;
        ok = true;
    });
    return ok;
}

std::vector<Frame> Debugger::stack(u32 thread, size_t most) const {
    std::unique_lock<std::mutex> lock(d->mutex);
    std::vector<Frame> out;
    d->onWorker(lock, [&] {
        const auto r = d->state == State::Stopped && !d->busy() ? d->registersOf(thread) : std::nullopt;
        if (r) out = d->frames(*r, most);
    });
    return out;
}

std::string Debugger::nameOf(u64 address) const { std::lock_guard<std::mutex> lock(d->mutex); return d->nameOf(address); }

std::string Debugger::Impl::nameOf(u64 address) {
    const Module* m = moduleAt(modules, address);
    if (!m) return {};
    auto it = exports.find(m->base);
    if (it == exports.end()) it = exports.emplace(m->base, namesOf(*m)).first;
    const size_t so = m->name.find(".so");
    const std::string file = m->name.substr(0, so != std::string::npos && so ? so : m->name.find_last_of('.'));
    const u32 rva = (u32)(address - m->base);
    auto e = std::upper_bound(it->second.begin(), it->second.end(), rva, [](u32 v, const auto& x) { return v < x.first; });
    if (e == it->second.begin()) return file + "+" + hex(rva);
    --e;
    while (e != it->second.begin() && std::prev(e)->first == e->first) --e;
    if (e->second.empty()) return file + "+" + hex(rva);
    return file + "!" + e->second + (e->first == rva ? "" : "+" + hex(rva - e->first));
}

std::optional<Place> Debugger::placeOf(u64 address) const {
    std::lock_guard<std::mutex> lock(d->mutex);
    const Module* m = moduleAt(d->modules, address);
    if (!d->live) return std::nullopt;
    return m ? Place{m->program ? "" : m->name, address - m->base} : Place{"*", address};
}

int Debugger::add(const Place& at, Kind kind, int size, std::string& err) {
    std::unique_lock<std::mutex> lock(d->mutex);
    if (kind == Kind::Code || kind == Kind::Execute) size = 1;
    if (size != 1 && size != 2 && size != 4 && size != 8) { err = "The size has to be 1, 2, 4 or 8 bytes"; return 0; }
    if (at.rva & (u64)(size - 1)) { err = "An address for " + std::to_string(size) + " bytes has to be a multiple of " + std::to_string(size); return 0; }
    if (kind != Kind::Code) {
        size_t used = 0;
        for (const Breakpoint& b : d->points) used += b.enabled && b.kind != Kind::Code;
        if (used >= 4) { err = "The processor has only 4 hardware breakpoints, remove or disable one first"; return 0; }
    }
    int id = 0;
    d->onWorker(lock, [&] {
        for (Breakpoint& b : d->points)
            if (b.at == at && b.kind == kind && b.size == size) { b.enabled = true; id = b.id; }
        if (!id) {
            Breakpoint b;
            id = b.id = d->nextId++;
            b.at = at;
            b.kind = kind;
            b.size = size;
            d->points.push_back(b);
        }
        d->resolve();
    });
    return id;
}

void Debugger::remove(int id) {
    std::unique_lock<std::mutex> lock(d->mutex);
    d->onWorker(lock, [&] {
        std::erase_if(d->points, [&](const Breakpoint& b) { return b.id == id; });
        d->resolve();
    });
}

void Debugger::enable(int id, bool on) {
    std::unique_lock<std::mutex> lock(d->mutex);
    d->onWorker(lock, [&] {
        for (Breakpoint& b : d->points) if (b.id == id) b.enabled = on;
        d->resolve();
    });
}

void Debugger::setBreakpoints(std::vector<Breakpoint> all) {
    std::unique_lock<std::mutex> lock(d->mutex);
    d->onWorker(lock, [&] {
        for (Breakpoint& b : all) { b.id = d->nextId++; b.address = 0; b.problem.clear(); }
        d->points = std::move(all);
        d->resolve();
    });
}

std::vector<Breakpoint> Debugger::breakpoints() const { std::lock_guard<std::mutex> lock(d->mutex); return d->points; }

bool Debugger::console() const { std::lock_guard<std::mutex> lock(d->mutex); return d->state != State::None && d->console(); }
void Debugger::type(const std::string& line) { std::lock_guard<std::mutex> lock(d->mutex); if (d->state != State::None) d->type(line); }

std::vector<std::string> Debugger::log(size_t from) const {
    std::lock_guard<std::mutex> lock(d->mutex);
    from = from > d->dropped ? from - d->dropped : 0;
    return from < d->lines.size() ? std::vector<std::string>(d->lines.begin() + from, d->lines.end()) : std::vector<std::string>{};
}
size_t Debugger::logged() const { std::lock_guard<std::mutex> lock(d->mutex); return d->dropped + d->lines.size(); }
void   Debugger::clearLog() { std::lock_guard<std::mutex> lock(d->mutex); d->dropped += d->lines.size(); d->lines.clear(); ++d->changes; }

}
