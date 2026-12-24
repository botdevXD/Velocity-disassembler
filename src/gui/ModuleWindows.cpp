#include "gui/Module.h"
#include "core/Types.h"
#include <windows.h>
#include <algorithm>
#include <cstdio>
#include <cstring>
#include <fstream>
#include <malloc.h>
#include <vector>

namespace velocity_dism::gui::module {

namespace fs = std::filesystem;

static std::string systemError(DWORD code) {
    char b[300] = "";
    DWORD n = FormatMessageA(FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_IGNORE_INSERTS, nullptr, code, 0, b, sizeof b, nullptr);
    while (n && (b[n - 1] == '\n' || b[n - 1] == '\r' || b[n - 1] == '.' || b[n - 1] == ' ')) b[--n] = 0;
    return n ? b : "error " + std::to_string(code);
}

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
    IMAGE_DOS_HEADER dos;
    DWORD mark = 0;
    IMAGE_FILE_HEADER head;
    WORD magic = 0;
    if (!at(0, dos) || dos.e_magic != IMAGE_DOS_SIGNATURE || dos.e_lfanew < 0 || !at((u64)dos.e_lfanew, mark) || mark != IMAGE_NT_SIGNATURE) return Look::Unreadable;
    const u64 optional = (u64)dos.e_lfanew + 4 + sizeof head;
    if (!at(optional - sizeof head, head) || !at(optional, magic)) return Look::Unreadable;
    const bool x64 = magic == IMAGE_NT_OPTIONAL_HDR64_MAGIC;
    std::vector<IMAGE_SECTION_HEADER> sections(head.NumberOfSections);
    for (size_t i = 0; i < sections.size(); ++i) if (!at(optional + head.SizeOfOptionalHeader + i * sizeof sections[0], sections[i])) return Look::Unreadable;
    const auto offset = [&](DWORD rva) -> u64 {
        for (const auto& x : sections) if (rva >= x.VirtualAddress && rva - x.VirtualAddress < x.SizeOfRawData) return (u64)x.PointerToRawData + (rva - x.VirtualAddress);
        return ~0ull;
    };
    IMAGE_DATA_DIRECTORY dir;
    IMAGE_EXPORT_DIRECTORY table;
    if (!at(optional + (x64 ? offsetof(IMAGE_OPTIONAL_HEADER64, DataDirectory) : offsetof(IMAGE_OPTIONAL_HEADER32, DataDirectory)), dir) || !dir.VirtualAddress || !at(offset(dir.VirtualAddress), table)) return Look::NoPlugin;
    bool info = false, load = false;
    for (DWORD i = 0; i < std::min<DWORD>(table.NumberOfNames, 65536) && !(info && load); ++i) {
        DWORD name = 0;
        char text[16];
        if (!at(offset(table.AddressOfNames) + i * 4ull, name) || !at(offset(name), text)) continue;
        info |= !std::memcmp(text, "vd_plugin_info", 15);
        load |= !std::memcmp(text, "vd_plugin_load", 15);
    }
    if (!info || !load) return Look::NoPlugin;
    return head.Machine == (sizeof(void*) == 8 ? IMAGE_FILE_MACHINE_AMD64 : IMAGE_FILE_MACHINE_I386) ? Look::Fine : Look::OtherSize;
}

void* open(const fs::path& file, std::string& why) {
    DWORD before = 0;
    SetThreadErrorMode(SEM_FAILCRITICALERRORS | SEM_NOOPENFILEERRORBOX, &before);
    struct Load { const wchar_t* path; HMODULE module; DWORD error; } load{file.c_str(), nullptr, 0};
    unsigned code = 0;
    const bool calm = shielded([](void* p) {
        Load& l = *static_cast<Load*>(p);
        l.module = LoadLibraryExW(l.path, nullptr, LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_DEFAULT_DIRS);
        if (!l.module) l.error = GetLastError();
    }, &load, code);
    SetThreadErrorMode(before, nullptr);
    if (load.module && calm) return load.module;
    why = "Windows did not load it: " + systemError(calm ? load.error : code);
    return nullptr;
}

void  close(void* module) { FreeLibrary(static_cast<HMODULE>(module)); }
void* find(void* module, const char* name) { return reinterpret_cast<void*>(GetProcAddress(static_cast<HMODULE>(module), name)); }

bool same(const fs::path& a, const fs::path& b) { return !_wcsicmp(a.c_str(), b.c_str()); }

fs::path program() {
    std::wstring exe(32768, L'\0');
    exe.resize(GetModuleFileNameW(nullptr, exe.data(), (DWORD)exe.size()));
    return exe;
}

static int stopped(DWORD code, unsigned& out) { out = code; return EXCEPTION_EXECUTE_HANDLER; }

bool shielded(void (*run)(void*), void* with, unsigned& code) {
    __try {
        run(with);
        return true;
    } __except (stopped(GetExceptionCode(), code)) {
        if (code == EXCEPTION_STACK_OVERFLOW) _resetstkoflw();
        return false;
    }
}

bool thrown(unsigned code) { return code == 0xE06D7363; }

std::string crashText(unsigned code) {
    char b[24];
    std::snprintf(b, sizeof b, "0x%08X", code);
    return b;
}

}
