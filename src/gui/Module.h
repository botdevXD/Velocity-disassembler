#pragma once
#include <filesystem>
#include <string>

namespace velocity_dism::gui::module {

#ifdef _WIN32
inline constexpr const char *kEnding = ".dll", *kPattern = "*.dll", *kAbout = "Plugins (*.dll)", *kFile = "DLL";
#else
inline constexpr const char *kEnding = ".so", *kPattern = "*.so", *kAbout = "Plugins (*.so)", *kFile = "shared library";
#endif

enum class Look { Fine, OtherSize, NoPlugin, Unreadable };
Look look(const std::filesystem::path& file);

void* open(const std::filesystem::path& file, std::string& why);
void  close(void* module);
void* find(void* module, const char* name);

bool same(const std::filesystem::path& a, const std::filesystem::path& b);
std::filesystem::path program();

bool shielded(void (*run)(void*), void* with, unsigned& code);
bool thrown(unsigned code);
std::string crashText(unsigned code);

}
