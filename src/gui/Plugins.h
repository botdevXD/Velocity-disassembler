#pragma once
#include "imgui.h"
#include <filesystem>
#include <string>
#include <vector>

namespace velocity_dism::gui {

struct PluginRow {
    std::string file, path, name, version, author, about, problem;
    std::vector<std::string> notes;
    size_t commands = 0;
    bool   on = false, running = false;
};

void servePlugins();
void drawPlugins();
void drawPluginMenu();
void drawPluginEntries();
void pluginKeys();
void stopPlugins();

std::vector<PluginRow> pluginRows();
void switchPlugin(size_t i, bool on);
void reloadPlugins();
bool loadPlugin(const std::filesystem::path& path);
void askLoadPlugin();
void openPluginFolder();
std::filesystem::path pluginFolder();
void setPluginFolder(const std::filesystem::path& path);

void pluginRenamed();
void pluginCommented();
bool takePluginManager();
bool pluginMessage(std::string& from, std::string& text);
void readPluginSetting(const char* line);
void writePluginSettings(ImGuiTextBuffer& out, const char* type);

}
