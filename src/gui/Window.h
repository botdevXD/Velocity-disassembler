#pragma once
#include "imgui.h"
#include <functional>
#include <string>
#include <vector>
#include <windows.h>

namespace velocity_dism::gui::window {

bool create(HINSTANCE inst, int show, const wchar_t* title);
void run(const std::function<void()>& frame);
void destroy();

HWND  handle();
float scale();
bool  closeAsked();
std::wstring dropped();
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

}
