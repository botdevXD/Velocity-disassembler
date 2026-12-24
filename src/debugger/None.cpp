#include "debugger/Core.h"

namespace velocity_dism::debugger {

std::vector<Process> processes() { return {}; }
bool canDebug(bool) { return false; }

namespace {

struct None : Debugger::Impl {
    void run(Launch) override {
        Lock lock(mutex);
        began = {true, "The debugger doesn't work on this system"};
        ready.notify_all();
    }
    size_t rawRead(u64, void*, size_t) const override { return 0; }
    bool   rawWrite(u64, const void*, size_t) override { return false; }
    std::string lastError() const override { return {}; }
    bool   lifted(u64) const override { return false; }
    void   arm(const std::vector<Breakpoint*>&) override {}
    Spot   spot(u32) override { return {}; }
    void   beginStep(u32, Task&) override {}
    void   cancelStep(u32, Task&) override {}
    void   passOver(u32) override {}
    void   idle(Lock&) override {}
    void   finish() override {}
    std::optional<Registers> registersOf(u32) override { return std::nullopt; }
    bool   change(u32, int, u64, std::string&) override { return false; }
    std::vector<Thread> threadsNow() override { return {}; }
    bool   same(const Module&) const override { return false; }
    Names  namesOf(const Module&) const override { return {}; }
    std::vector<Frame>   frames(const Registers&, size_t) const override { return {}; }
    std::optional<Frame> caller(const Registers&) const override { return std::nullopt; }
};

}

std::unique_ptr<Debugger::Impl> Debugger::Impl::create() { return std::make_unique<None>(); }

}
