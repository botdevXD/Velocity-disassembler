#include "gui/Module.h"
#include "core/Types.h"
#include <csetjmp>
#include <csignal>
#include <cstring>
#include <dlfcn.h>
#include <elf.h>
#include <fstream>
#include <memory>
#include <mutex>
#include <utility>
#include <vector>

namespace velocity_dism::gui::module {

namespace fs = std::filesystem;

static constexpr unsigned kThrown = ~0u;

Look look(const fs::path& path) {
    std::error_code ec;
    const uintmax_t size = fs::file_size(path, ec);
    if (ec || size > (256u << 20)) return Look::Unreadable;
    std::vector<char> file((size_t)size);
    std::ifstream in(path, std::ios::binary);
    if (!in.read(file.data(), (std::streamsize)file.size())) return Look::Unreadable;
    const auto at = [&](u64 where, auto& to) {
        if (where > file.size() || sizeof to > file.size() - (size_t)where) return false;
        std::memcpy(&to, file.data() + where, sizeof to);
        return true;
    };
    Elf64_Ehdr head;
    if (!at(0, head) || std::memcmp(head.e_ident, ELFMAG, SELFMAG) || head.e_type != ET_DYN) return Look::Unreadable;
    if (head.e_ident[EI_CLASS] != ELFCLASS64) return Look::OtherSize;
    if (head.e_machine != EM_X86_64) return Look::Unreadable;
    std::vector<Elf64_Shdr> sections(head.e_shnum);
    for (size_t i = 0; i < sections.size(); ++i) if (!at(head.e_shoff + i * sizeof sections[0], sections[i])) return Look::Unreadable;
    bool info = false, load = false;
    for (const Elf64_Shdr& s : sections) {
        if (s.sh_type != SHT_DYNSYM || s.sh_link >= sections.size()) continue;
        for (u64 i = 0; i < s.sh_size / sizeof(Elf64_Sym) && !(info && load); ++i) {
            Elf64_Sym symbol;
            char name[15];
            if (!at(s.sh_offset + i * sizeof symbol, symbol) || symbol.st_shndx == SHN_UNDEF || !at(sections[s.sh_link].sh_offset + symbol.st_name, name)) continue;
            info |= !std::memcmp(name, "vd_plugin_info", 15);
            load |= !std::memcmp(name, "vd_plugin_load", 15);
        }
    }
    return info && load ? Look::Fine : Look::NoPlugin;
}

void* open(const fs::path& file, std::string& why) {
    struct Load { const char* path; void* module; const char* error; } load{file.c_str(), nullptr, nullptr};
    unsigned code = 0;
    const bool calm = shielded([](void* p) {
        Load& l = *static_cast<Load*>(p);
        l.module = dlopen(l.path, RTLD_NOW | RTLD_LOCAL);
        if (!l.module) l.error = dlerror();
    }, &load, code);
    if (load.module && calm) return load.module;
    why = "Linux did not load it: " + (calm ? std::string(load.error ? load.error : "no reason given") : crashText(code));
    return nullptr;
}

void  close(void* module) { dlclose(module); }
void* find(void* module, const char* name) { return dlsym(module, name); }

bool same(const fs::path& a, const fs::path& b) { return a == b; }

fs::path program() {
    std::error_code ec;
    return fs::read_symlink("/proc/self/exe", ec);
}

static thread_local sigjmp_buf* t_back = nullptr;
static constexpr int kSignals[] = {SIGSEGV, SIGBUS, SIGFPE, SIGILL, SIGTRAP};
static struct sigaction g_before[std::size(kSignals)];

static void caught(int signal, siginfo_t* info, void* context) {
    if (t_back) siglongjmp(*t_back, signal);
    for (size_t i = 0; i < std::size(kSignals); ++i) {
        if (kSignals[i] != signal) continue;
        if (g_before[i].sa_flags & SA_SIGINFO) { g_before[i].sa_sigaction(signal, info, context); return; }
        if (g_before[i].sa_handler != SIG_DFL && g_before[i].sa_handler != SIG_IGN) { g_before[i].sa_handler(signal); return; }
        sigaction(signal, &g_before[i], nullptr);
        if (info->si_code <= 0) raise(signal);
    }
}

namespace {
struct SpareStack {
    static constexpr size_t kSize = 128 << 10;
    std::unique_ptr<char[]> room{new char[kSize]};
    stack_t before{};
    SpareStack() {
        stack_t now{};
        now.ss_sp = room.get();
        now.ss_size = kSize;
        sigaltstack(&now, &before);
    }
    ~SpareStack() { sigaltstack(&before, nullptr); }
};
}

bool shielded(void (*run)(void*), void* with, unsigned& code) {
    static std::once_flag once;
    std::call_once(once, [] {
        struct sigaction now {};
        now.sa_sigaction = caught;
        now.sa_flags = SA_SIGINFO | SA_ONSTACK;
        sigemptyset(&now.sa_mask);
        for (size_t i = 0; i < std::size(kSignals); ++i) sigaction(kSignals[i], &now, &g_before[i]);
    });
    static thread_local SpareStack spare;
    (void)spare;
    sigjmp_buf here;
    sigjmp_buf* const before = t_back;
    if (const int signal = sigsetjmp(here, 1)) {
        t_back = before;
        code = (unsigned)signal;
        return false;
    }
    t_back = &here;
    try {
        run(with);
        t_back = before;
        return true;
    } catch (...) {
        t_back = before;
        code = kThrown;
        return false;
    }
}

bool thrown(unsigned code) { return code == kThrown; }

std::string crashText(unsigned code) {
    if (const char* name = sigabbrev_np((int)code)) return std::string("SIG") + name;
    return "signal " + std::to_string(code);
}

}
