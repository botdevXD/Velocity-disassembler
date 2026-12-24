#pragma once
#include "imgui.h"
#include <filesystem>
#include <functional>
#include <string>
#include <vector>

namespace velocity_dism::gui::window {

bool create(const char* title);
void run(const std::function<void()>& frame);
void destroy();
void quit();
void wake();

void* handle();
float scale();
bool  closeAsked();
void  setTitle(const std::string& title);
std::filesystem::path dropped();
bool  maximized();
void  minimize();
void  toggleMaximized();

struct TitleBar {
    float               height = 0;
    std::vector<ImVec4> items;
    ImVec4              maximize;
};
void setTitleBar(TitleBar bar);

ImTextureRef logo(int size);

struct Filter { const char* name; const char* patterns; };
struct Ask {
    const char*           title = "";
    std::vector<Filter>   filters;
    std::filesystem::path at;
    const char*           ending = nullptr;
};
std::filesystem::path askOpen(const Ask& a);
std::filesystem::path askSave(const Ask& a);
void openFolder(const std::filesystem::path& folder);

}
