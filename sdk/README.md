# Velocity Dism SDK

A plugin is a DLL that Velocity Dism loads, or an `.so` file on Linux. It can read the open program, rename things, add commands to the **Plugins** menu and show its own windows.

Everything is in one header, [velocity_sdk.h](velocity_sdk.h). It is plain C, so any language that can make a DLL with C exports works.

[sig_maker](sig_maker) is a complete example. It makes and finds byte signatures, and uses nothing but this header.

## Your first plugin

`hello.cpp`:

```cpp
#include "velocity_sdk.h"
#include <cstdio>

VD_PLUGIN_INFO("Hello", "1.0", "Your name", "Counts the functions of the program")

static const VdApi* vd;
static VdPlugin* self;

static void VD_CALL count(void*) {
    VdProgram program;
    if (!vd->program(&program)) return;
    char text[100];
    std::snprintf(text, sizeof text, "%llu functions", (unsigned long long)program.functions);
    vd->message(self, text);
}

VD_EXPORT int VD_CALL vd_plugin_load(const VdApi* api, VdPlugin* plugin) {
    vd = api;
    self = plugin;
    VdCommand command = {"Count functions", "Ctrl+Alt+H", VD_NEEDS_PROGRAM, 0, count, nullptr};
    return vd->add_command(self, &command);
}
```

`CMakeLists.txt`, with the path to this folder:

```cmake
cmake_minimum_required(VERSION 3.20)
project(hello LANGUAGES CXX)
add_library(hello MODULE hello.cpp)
target_include_directories(hello PRIVATE "C:/path/to/sdk")
```

Build it as Release:

```powershell
cmake -S . -B build
```

```powershell
cmake --build build --config Release
```

Put `hello.dll` into the `plugins` folder next to `velocity_dism.exe` (**Plugins > Open plugins folder**) and choose **Plugins > Reload plugins**. **Plugins > Load plugin...** loads a DLL from anywhere until you close the app.

The plugin needs the same size as the app: a 64-bit DLL for the x64 version, a 32-bit DLL for the x86 version.

### While you work on it

On Linux the same `CMakeLists.txt` makes `libhello.so`. Build it with GCC's `-fno-gnu-unique`, or the old version can stay loaded after a reload.

Windows locks a DLL while it is loaded. Untick the plugin in **Plugins > Manage plugins...**, build it, and tick it again. Velocity Dism can stay open.

If a plugin crashes, it is turned off and the reason is in the manager and in **Plugins > Output**. A crash in a thread that the plugin started itself cannot be caught and closes the app.

A plugin has the same rights as any other program, so only use ones you trust.

## What a DLL exports

| Function | |
| --- | --- |
| `vd_plugin_info` | Needed. The `VD_PLUGIN_INFO` macro writes it |
| `vd_plugin_load` | Needed. Keep `api` and `self`, add your commands, return 1. Return 0 if it cannot start |
| `vd_plugin_unload` | Optional. Stop and join your threads here |
| `vd_plugin_event` | Optional. Gets `VD_EVENT_OPENED`, `VD_EVENT_CLOSED`, `VD_EVENT_REBASED`, `VD_EVENT_RENAMED` and `VD_EVENT_COMMENTED` |

## Rules

- Functions that return `int` return 1 if it worked and 0 if not. `last_error` says why.
- A text you get stays valid until you call the same function again on the same thread. Copy it if you need it longer.
- Addresses are the ones on screen, so they change when the user rebases.
- The calls that read the program work on every thread. The others work only on the window's thread, which is where commands, events and windows run. `run_on_window` gets you there from your own thread.
- Commands, events and windows hold up the app while they run. Do long work in your own thread.
- Later versions only add to the end of `VdApi`. A plugin keeps working with newer versions of the app.

## Read the program

These work on every thread.

| Call | |
| --- | --- |
| `program(&out)` | Path, base, size, entry point, 32 or 64 bits, format and how many functions, sections, imports and exports there are. 0 if nothing is open |
| `section(index, &out)` | Name, start, end and `VD_READABLE`, `VD_WRITABLE`, `VD_EXECUTABLE` |
| `function(index, &out)` | The functions in the order of their addresses |
| `function_at(address, &out)` | The function that contains an address |
| `instruction(address, &out)` | One instruction: length, bytes, mnemonic, what it does (`VD_FLOW_...`), where it goes or points to, and where the displacement and the immediates are in its bytes |
| `import_entry(index, &out)`, `export_entry(index, &out)` | Imports and exports |
| `read(address, out, size)` | Bytes. Returns how many it copied |
| `find(bytes, mask, size, from, to, out, most)` | Every place with these bytes. In the mask, 0xFF is a fixed byte and 0 is any byte, no mask means all are fixed. 0 for both `from` and `to` is the whole program. Returns how many it found and stops at `most`, so 2 is enough to see if something is there only once |
| `references(address, out, most)` | Who refers to an address (`VD_REF_...`). Returns how many there are, also if that is more than `most` |
| `strings(out, most)`, `string(address)` | The addresses of all strings, and the text at one |
| `name(address)`, `address_of(name, &out)` | From an address to its name and back |
| `comment(address)` | The user's comment at an address, or null |
| `disassembly(address)` | One line of disassembly |
| `pseudocode(address)` | The pseudocode of the function that contains the address |

`target_kind` in `VdInstruction` says what `target` is: `VD_TARGET_CODE` for jumps and calls, `VD_TARGET_MEMORY` for memory it reads or writes, `VD_TARGET_ADDRESS` for an address it only calculates.

## Work with the window

| Call | |
| --- | --- |
| `add_command(self, &command)` | A command in the Plugins menu. `VD_NEEDS_PROGRAM` turns it off while nothing is open, `VD_CODE_MENU` puts it into the right-click menu of the code as well. The shortcut can be null. It needs Ctrl or Alt with a letter or digit, or one of F1 to F12 |
| `cursor(&out)` | The address the user is at |
| `highlighted()` | The word the user clicked |
| `jump(address)` | Goes there |
| `rename(address, name)` | An empty name gives the default name back |
| `set_comment(address, text)` | A comment at an address. It shows in the disassembly, the graph and the pseudocode. Null or an empty text deletes it |
| `print(self, text)` | A line in the output panel. Works on every thread |
| `message(self, text)` | A message box. Works on every thread |
| `status(text)` | The text in the status bar |
| `copy(text)` | Puts text on the clipboard |
| `setting(self, key)`, `set_setting(self, key, value)` | Settings that are still there next time. Null deletes one |
| `run_on_window(self, run, user)` | Runs a function on the window's thread soon. Works on every thread |
| `window_handle()` | The `HWND`, for your own Windows dialogs. On Linux it is the `SDL_Window*` |

## Your own windows

`open_window(self, title, width, height, draw, user)` opens a window. Your `draw` function runs for every frame until the user or `close_window` closes it, and says what is in the window right now:

```cpp
static int g_times = 0;

static void VD_CALL draw(void*) {
    if (vd->ui_button("Press me")) ++g_times;
    vd->ui_same_line();
    vd->ui_text(std::to_string(g_times).c_str());
}
```

| Call | |
| --- | --- |
| `ui_text(text)`, `ui_note(text)` | Text, and text in grey |
| `ui_button(label)` | 1 when it was pressed |
| `ui_checkbox(label, &value)` | 1 when it changed |
| `ui_choice(label, &value, items, count)` | A list to pick one from. 1 when it changed |
| `ui_input(label, hint, text, size)` | A text field. Returns `VD_INPUT_CHANGED` or `VD_INPUT_ENTER` |
| `ui_code(id, text, lines)` | Text the user can select and copy |
| `ui_table(id, columns, count, rows, height, cell, user)` | A table that calls `cell` only for the rows on screen, so millions are fine. A height of 0 fills the window. Returns the row that was clicked, or -1 |
| `ui_progress(done, text)` | From 0 to 1. Below 0 if you don't know |
| `ui_separator()`, `ui_same_line()` | A line, and the next thing beside the last one |
| `ui_disabled(1)`, `ui_disabled(0)` | Greys out what comes after it, and stops that |

Two things with the same label need different names behind it: `"Copy##first"` and `"Copy##second"` both show as Copy.
