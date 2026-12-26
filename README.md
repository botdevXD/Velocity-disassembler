# Velocity Dism

A disassembler and decompiler for Windows, Linux and Intel Mac programs, written in C++20. It runs on Windows and Linux. It opens 32-bit and 64-bit binaries, finds the functions, and shows them as a graph, as a listing of the whole image, or as C pseudocode.

You get two programs:

| Program Windows | What it is |
| --- | --- |
| `velocity_dism.exe` | The app |
| `velocity_dism_cli.exe` | The same engine for the command line and scripts |

| Program Linux | What it is |
| --- | --- |
| `velocity_dism` | Same as the windows version, except it works for linux |
| `velocity_dism_cli` | Same as the windows version, except it works for linux |

## Features

**Files**

- Windows PE files (`.exe`, `.dll`), 32-bit and 64-bit
- Linux ELF files (programs and `.so` libraries, with or without symbols), 32-bit and 64-bit
- Mac Mach-O files (programs, `.dylib`, universal files) with Intel code
- PDB files: names, types, parameters and structures from the debug information. The app offers the matching PDB when it finds one
- Databases (`.veldb`) that keep your names, comments, the base address, the PDB and the program itself in one file

**Views**

- Linear view of the whole image, every section included, not just the current function. An address gets a label only if something jumps or refers to it, and the label lists the exact places, like `sub_401000+5Ej`. Double click one to go there
- Control flow graph of a function
- Pseudocode with typed variables, strings, global names, structure offsets, loops and `switch`
- Up to three views side by side, with panels you can dock where you like. The linear view and the pseudocode follow each other's cursor
- Line numbers in the pseudocode
- Instructions without a C form keep what goes in and what comes out: `_RAX = 1;`, `__asm { cpuid }`, `v5 = _RCX;`
- `try`/`catch` in Windows, Mac and Linux programs, and `__try`/`__except`/`__finally` in Windows programs, with the code of the handlers and the type they catch
- Hand-written code that passes values in unusual registers, like AES and SHA routines: they show up by name in the function and where it is called, for example `_XMM2 = ...` and `v5 = _XMM2`
- Object unwinding: the destructors that only run when an exception passes, as `__wind { ... } __unwind { ... }` like in IDA. Turn it off with **View > Show object unwinding**, or with `--no-unwinds` on the command line
- Panels for functions, imports, exports, strings, C++ class names from RTTI, segments, references, raw bytes and the structures a function uses

**Working in it**

- Rename functions, globals, variables and parameters
- Comments in the pseudocode, the linear view and the graph. A comment at an address shows in all three, and lines without one, like `else` or the declaration of a variable, can have a comment too
- Texts that are copied in pieces show up as `strcpy`, and the runtime's own `memset`, `memmove`, `strcmp` and so on are recognized
- Turn data into a string with A, for text that the program reads in pieces like numbers
- Double click a name to go to it, with back and forward. A reference takes you to its instruction and to the matching line of the pseudocode
- Go to any address, RVA or name
- Rebase the program: addresses and generated names follow
- Cross-references from code, data and `.pdata`. Click a name or a string in the pseudocode and press X
- Search for text, regular expressions, constants and byte patterns with `??`. Text copied from the listing or the pseudocode, like `"{\"type\":\"table\""`, also works in the Strings filter
- Show constants in hex or decimal
- Reset the pointer type of a variable
- Fake code in obfuscated programs is found and left out: jumps whose condition always has the same result, jumps over junk bytes, and code that could never run. In 64-bit Windows programs a function also ends where the exception table says it does, so junk can't pull the next function into it. The junk stays visible as data in the listing
- Obfuscated functions are simplified in the pseudocode: constants that are calculated from a checked value show up as plain numbers, checks of a scrambled value as `x == 3`, branches that can never happen are left out, and calls to calculated addresses get the name of the function. Only what can't happen is removed. A jump into junk stays visible as `JUMPOUT(0x...)` with its condition. Turn it off with **View > Simplify obfuscated code**, or with `--no-untangle` on the command line
- Functions with more than 6,000 instructions are decompiled in the background, so the window stays usable
- C++ names are demangled
- C++ classes are read from RTTI: vftables, type descriptors, base classes and thrown types get their names without a PDB, and every field is labelled. Linux and Mac programs get their type info and vtables named the same way
- Export all pseudocode to a `.c` file or the whole disassembly to a text file

**Debugger**

- Start a program or attach to a running one, 32-bit and 64-bit. On Windows it debugs Windows programs with the normal debug API, on Linux it debugs Linux programs with `ptrace`. There is no driver
- Breakpoints from the linear view, the graph and the pseudocode, saved in the database. Up to four hardware breakpoints, which also stop when memory is written or read
- Step by instruction, or by line when you are in the pseudocode. Run to the cursor or until the function returns
- Registers, flags, stack, call stack, threads, loaded files, memory and the code outside of your program, with names, texts and vftables next to the values. Double-click a value to change it
- Your image base stays as it is, addresses are translated to where the program really runs
- On Linux, the **Log** tab shows what the program prints, and you can type into the program there

**Speed**

- A 160 MB program with 365,000 functions and 26 million instructions opens in about a second on a Ryzen 9 5950X with 16 threads, and 0.75 seconds of that is the analysis
- Analysis and export run on several threads. The default is half of your logical processors, change it in **Analysis > Threads...**

**Plugins**

- Write your own plugins as DLLs, or `.so` files on Linux, with the [SDK](sdk/README.md). They can read the program, add commands and shortcuts and show their own windows
- A sig maker comes with it: byte signatures for an instruction, a function or the places that refer to it, in four formats, and a search for signatures

**MCP server**

- AI clients that speak MCP can read the program you have open, see [MCP server](#mcp-server)

## Build

This part is about Windows. For Linux see [Linux](#linux).

You need:

- Windows 10 or 11
- Visual Studio with the **Desktop development with C++** workload. It is built and tested with Visual Studio 2026
- CMake 3.21 or newer (Visual Studio brings one)
- Git and an internet connection for the first configure. CMake downloads [Zydis](https://github.com/zyantific/zydis) 4.1.1 and the docking branch of [Dear ImGui](https://github.com/ocornut/imgui)

### Visual Studio

1. **File > Open > Folder...** and pick the folder with `CMakeLists.txt`.
2. Choose a configuration: **x64 Release** for normal use. There is also **x64 Debug**, **x86 Release** and **x86 Debug**.
3. Pick `velocity_dism.exe` as the startup item and press F5, or use **Build > Build All**.

The programs end up in `out\build\x64-release\bin`, or the folder with the name of the configuration you chose. Plugins are in `plugins` next to them.

### Command line

Run this in the folder with `CMakeLists.txt`:

```powershell
cmake -S . -B build
```

```powershell
cmake --build build --config Release --parallel
```

The programs end up in `build\bin\Release`. They need no other files, so you can copy them anywhere. Take the `plugins` folder along if you want the sig maker.

A 64-bit build opens 32-bit programs too. The 32-bit build (add `-A Win32` to the first command) gives the same results, but Windows lets it use 4 GB of memory at most. A program that needs more gives an error message instead of opening.

### Without internet

If you already have the sources of Zydis (with its `dependencies/zycore` submodule) and Dear ImGui, point CMake at them and nothing is downloaded:

```powershell
cmake -S . -B build -DFETCHCONTENT_SOURCE_DIR_ZYDIS=C:/src/zydis -DFETCHCONTENT_SOURCE_DIR_IMGUI=C:/src/imgui
```

### Linux

It needs SDL3 3.4 and GCC 15, or newer. Arch, Ubuntu 26.04 and Debian testing have both. Debian 13 and Ubuntu 24.04 are too old. It is tested on Arch.

Install what it needs on Arch:

```bash
sudo pacman -S --needed base-devel cmake git sdl3 ttf-jetbrains-mono noto-fonts
```

Or on Ubuntu and Debian:

```bash
sudo apt install build-essential cmake git libsdl3-dev fonts-jetbrains-mono fonts-noto-core
```

Run this in the folder with `CMakeLists.txt`:

```bash
cmake -S . -B build
```

```bash
cmake --build build --parallel $(nproc)
```

```bash
./build/bin/velocity_dism
```

- **Desktops:** it runs on Wayland and X11
- **File dialogs:** they come from your desktop through `xdg-desktop-portal`, or from `zenity`. Without either one, drop files on the window or pass the path on the command line
- **Ready-made version:** the `linux` file of a [release](https://github.com/botdevXD/Velocity-disassembler/releases) runs on the same systems and only needs SDL3 and the fonts. SDL3 is called `sdl3` on Arch and `libsdl3-0` on Ubuntu and Debian
- **Fonts:** it uses JetBrains Mono and Noto Sans, or DejaVu and Liberation if they are missing
- **Attaching:** most systems only let a debugger attach to programs it started itself. `sudo sysctl kernel.yama.ptrace_scope=0` allows the rest until the next restart. Starting a program with **F9** always works. Linux allows one debugger per program, so a program that another one already traces can't be attached to. The message says which program it is. Programs in a sandbox like Flatpak work too
- **Differences:** each system debugs its own programs, and plugins are `.so` files. Everything else is the same, and a database made on one system opens on the other

### Releases

GitHub builds every push to `main` for Windows x64 and x86 and for Linux. If the version in `assets/velocity.rc` has no release yet, it also makes one:

1. Change the version in `assets/velocity.rc`, for example to `1.0.7`.
2. Commit and push. When all builds are done, the release `v1.0.7` is online with `Velocity-Disassembler.win.x64.7z`, `Velocity-Disassembler.win.x86.7z` and `Velocity-Disassembler.linux.x64.tar.gz`.

The descriptions of the commits since the last release become its notes. If a build fails, nothing is released. The **Actions** tab shows why, and has the files of every push. The steps are in `.github/workflows/release.yml`.

## Use the app

1. Start `velocity_dism.exe` and drop a program on the window. **File > Open...** and passing the file on the command line work too.
2. Pick a function on the left. **Space** switches between graph and linear, **F5** shows the pseudocode.
3. **Ctrl+S** saves your work as a `.veldb`. Open that file, or the program again, to continue.

To debug it, press **F9**, enter its arguments and press Enter. It stops at the entry point. For a program that already runs use **Debugger > Attach to a process...**. If you open a dump, attach to the program it was made from: it is recognized by its header, and in the **Files** tab you can choose another file yourself.

To add a PDB, drop it on the window or use **File > Load PDB file...**. It stays in the database. You get a warning if the PDB belongs to a different build.

| Key | Action |
| --- | --- |
| G | Go to an address, RVA or name |
| Esc, Ctrl+Enter | Back, forward |
| Space | Graph / linear |
| F5, Tab | Pseudocode and back |
| N | Rename |
| ; or / | Comment |
| A | Turn the data into a string, and back |
| X | References to the name under the cursor |
| Ctrl+X | References to the function |
| H | Constant in hex / decimal |
| Shift+F12 | Strings |
| Shift+F4 | Names: vftables, type descriptors and the rest of the RTTI |
| Ctrl+Alt+S, Ctrl+Alt+F | Make a signature, find a signature (sig maker plugin) |
| Ctrl+F | Filter names or strings |
| Alt+T, Alt+I, Alt+B | Search text, a value, bytes |
| Ctrl+T, Ctrl+I, Ctrl+B | Find the next one |
| Alt+Up, Alt+Down | Previous / next highlighted word |
| Alt+Shift+Up, Alt+Shift+Down | Where a register is set / used |
| F9 | Start debugging, continue |
| F2 | Breakpoint on and off. A click left of the line does the same |
| F7, F8 | Step into, step over |
| Ctrl+F7 | Run until the function returns |
| F4 | Run to the cursor |
| Pause, Ctrl+F2 | Pause the program, end it |
| Ctrl+S | Save the database |
| Ctrl+wheel | Zoom the graph |

**Help > Keys and about** has the list too.

## Command line

```powershell
velocity_dism_cli.exe program.exe --decompile 0x140001000
```

| Option | Does |
| --- | --- |
| `--funcs N` | List the top N functions |
| `--disasm 0xVA` | Disassembly of a function, by block |
| `--decompile 0xVA` | Pseudocode of a function |
| `--no-unwinds` | Leave out the code that only runs for exceptions: destructors and `__finally` |
| `--no-untangle` | Show obfuscated functions as they are, with fake branches and calculated constants |
| `--xrefs 0xVA` | References to an address |
| `--rtti` | Names that come from RTTI |
| `--strings TEXT N` | Strings that contain a text |
| `--find-text`, `--find-regex`, `--find-value`, `--find-bytes` | Search the program |
| `--pdb FILE` | Use a PDB, `auto` takes the matching one next to the program |
| `--rebase 0xBASE` | Move the image first |
| `--rename 0xVA NAME` | Name an address |
| `--comment 0xVA TEXT` | Write a comment at an address |
| `--string 0xVA` | Turn the data at an address into a string |
| `--save-db FILE` | Save a database |
| `--export-c FILE` | Pseudocode of all functions |
| `--export-asm FILE` | Disassembly of the whole program |
| `--threads N` | Number of threads |

Start it without arguments for the full list. Programs from the Windows system folders are refused unless you add `--force`.

## MCP server

Start it in **Analysis > MCP server...**. It is off until you do, and the same dialog can start it together with the app. The first port is 13337. If a port is taken, it tries the next one until it finds a free one, and the dialog shows which one it got. It only listens on your own computer.

To connect Claude Code, for example:

```powershell
claude mcp add --transport http velocity http://127.0.0.1:13337/mcp
```

There are 29 tools:

- **Overview:** `server_health`, `survey_binary`, `list_funcs`, `lookup_funcs`, `list_globals`, `imports`, `exports`
- **Code:** `decompile`, `disasm`, `analyze_function`, `basic_blocks`, `callees`, `callgraph`, `xrefs_to`
- **Search:** `find`, `find_regex`, `find_bytes`, `search_text`, `make_signature`
- **Data:** `get_bytes`, `get_int`, `get_string`, `get_global_value`, `int_convert`
- **The window:** `get_cursor`, `jump_to`, `rename`, `set_comments`, `idb_save`

## Limits

- x86 and x86-64 only. Files with nothing but ARM code are refused with a message
- 32-bit Mac programs are read, but this is not tested
- Linux kernel modules, object files (`.o`), core dumps and x32 programs can't be opened. Debug information in Linux programs (DWARF) is not read, so names come from the symbols and there are no types
- The debugger only runs programs on this PC, and only those of the system you are on. The 32-bit version of the app can only debug 32-bit programs. It stays with the program you started: other programs that this one starts run on without it. It doesn't hide: a program that looks for a debugger finds one
- No patching of files, no scripting, and types can't be edited by hand
- Big programs need memory: one of 160 MB takes about 2.3 GB while it loads
- A function is analyzed up to 300,000 instructions. The pseudocode says so when the rest is missing
- Pseudocode is a reconstruction. Check it against the disassembly when a detail matters
- In 64-bit Windows programs the compiler puts a second copy of a `__finally` block on the normal path. The pseudocode shows both, with a note next to the `__finally`
- `_local_unwind();` marks a `return`, `break` or `goto` that leaves a `__try` early and runs its `__finally` block first
- With several `try` blocks inside each other, a handler can end up behind a `goto` instead of inside its `catch`
- Code that a compiler moved out of or into a `try` can end up on the wrong side of its brace when the call there cannot throw

## Source

| Folder | Holds |
| --- | --- |
| `src/core` | Threads, JSON, name decoding, compression |
| `src/pe`, `src/elf`, `src/macho`, `src/image` | Reading program files |
| `src/debug` | Reading PDB files |
| `src/disasm` | Decoding instructions with Zydis |
| `src/analysis` | Functions, references, strings, search, databases |
| `src/decompiler` | From instructions to pseudocode |
| `src/debugger` | Running and controlling another program |
| `src/gui` | The app. `Window.cpp` and `ModuleWindows.cpp` are for Windows, `WindowSdl.cpp` and `ModuleLinux.cpp` for Linux |
| `src/app` | The command line program |
| `src/mcp` | The MCP server |
| `tests` | Checks |

## Tests

The checks are not part of the normal build, so name the ones you want:

```powershell
cmake --build build --config Release --target gui_check --target graph_check --target codeview_check --target search_check --target pdb_dump --target macho_dump --target constants_check --target shapes_check
```

This checks that rebasing preserves import thunks and their return types. Pass a program with import thunks, such as the Release CLI built above:

```powershell
cmake --build build --config Release --target rebase_check
build/bin/Release/rebase_check.exe build/bin/Release/velocity_dism_cli.exe
```

The most useful one decompiles a library, compiles the pseudocode again and compares what both versions do. It needs Python and the Visual Studio compiler:

```powershell
python tests/roundtrip/run.py build/bin/Release/velocity_dism_cli.exe x64 build/roundtrip
```

This one starts the app and compares the MCP server's answers with the command line program. It uses the library the check above built. The file can't have its PDB next to it, because the app would stop and ask about it:

```powershell
python tests/mcp/run.py build/bin/Release build/roundtrip/subject.dll
```

This one compiles random C code and checks that every block of it shows up in the pseudocode. Run it where `cl` is in the path, the 2 is the number of programs:

```powershell
python tests/keeps/run.py build/bin/Release/velocity_dism_cli.exe 2 cl.exe
```

This one does the same as the round trip for functions with `try`/`catch` and `__try`/`__except`. The options at the end go to the compiler, `clang` uses clang-cl instead, `random=5` tests invented functions instead of the fixed ones, and `source=tests/exceptions/unwind.cpp` tests destructors and `__finally`:

```powershell
python tests/exceptions/run.py build/bin/Release/velocity_dism_cli.exe x64 build/exceptions /O2
```

This one makes large functions with hundreds of fake jumps and compares their pseudocode with the same functions without them:

```powershell
python tests/fakes/run.py build/bin/Release/velocity_dism_cli.exe
```

This one makes functions that end in junk or share code, and checks where they end, that every label in the listing has a real jump or reference behind it, and that every jump has its label. It also checks any Windows programs you add at the end:

```powershell
python tests/labels/run.py build/bin/Release/velocity_dism_cli.exe build/roundtrip/subject.dll
```

This one compiles functions with all kinds of `switch` for 32-bit and 64-bit with three optimization levels, compiles their pseudocode again and checks that both give the same results:

```powershell
python tests/switches/run.py build/bin/Release/velocity_dism_cli.exe build/switches
```

This one makes files with normal and UTF-16 strings right behind each other and checks that every one is found whole. In programs you add at the end, it checks that no two strings overlap:

```powershell
python tests/strings/run.py build/bin/Release/velocity_dism_cli.exe build/roundtrip/subject.dll
```

This one compiles 32-bit functions that pass `double` arguments on to others with three optimization levels, compiles their pseudocode again and checks that both give the same results:

```powershell
python tests/doubles/run.py build/bin/Release/velocity_dism_cli.exe build/doubles
```

These two assemble functions with unusual endings (32-bit and 64-bit) and unusual ways to pass arguments (32-bit), and check where the functions end and what their calls get:

```powershell
python tests/ends/run.py build/bin/Release/velocity_dism_cli.exe build/ends
```

```powershell
python tests/arguments/run.py build/bin/Release/velocity_dism_cli.exe build/arguments
```

This one compiles functions that return floats, integers and pointers with three optimization levels, and checks that the pseudocode returns the right kind:

```powershell
python tests/returns/run.py build/bin/Release/velocity_dism_cli.exe build/returns
```

This one opens every file you give it with one thread and then several times with all of them, and checks that the pseudocode and the disassembly are always the same:

```powershell
python tests/steady/run.py build/bin/Release/velocity_dism_cli.exe build/steady build/roundtrip/subject.dll
```

This one compiles sums, products and comparisons of mixed sizes with `/Od`, `/O1` and `/O2`, compiles their pseudocode again and checks that both give the same results:

```powershell
python tests/sums/run.py build/bin/Release/velocity_dism_cli.exe build/sums
```

This one makes libraries look like they were dumped from memory, where all of the data counts as code, and checks that the pseudocode stays the same. It takes any number of them:

```powershell
python tests/dumps/run.py build/bin/Release/velocity_dism_cli.exe build/dumps build/roundtrip/subject.dll
```

This one compiles functions that check for NaN with three optimization levels, compiles their pseudocode again and checks that both give the same results:

```powershell
python tests/nans/run.py build/bin/Release/velocity_dism_cli.exe build/nans
```

This one builds classes with all kinds of inheritance and compares the names from RTTI with the ones in the PDB:

```powershell
python tests/rtti/build.py build/rtti
```

```powershell
python tests/rtti/run.py build/bin/Release/velocity_dism_cli.exe build/rtti/msvc_x64_O2/msvc_x64_O2.dll build/rtti/msvc_x64_O2/msvc_x64_O2.pdb
```

This one checks where every line of pseudocode starts: a breakpoint on a line has to stop before anything in that line runs, and has to show up on that line. It takes any program:

```powershell
cmake --build build --config Release --target lines_check
build/bin/Release/lines_check.exe build/roundtrip/subject.dll
```

This one starts, steps and attaches to a small program of its own and compares every step, breakpoint and call stack with what should happen. Pass the 32-bit target to the 64-bit check too:

```powershell
cmake --build build --config Release --target debugger_check
build/bin/Release/debugger_check.exe build/bin/Release/debugger_target.exe
```

On Linux it also checks signals, `fork` and `exec`, libraries that are loaded later, and typing into the program. The target can be built in other ways too, like with `-static`. The 32-bit one below needs no 32-bit C library and does parts 1 to 4:

```bash
cmake --build build --target debugger_check
build/bin/debugger_check build/bin/debugger_target
g++ -std=gnu++20 -m32 -DBARE -nostdlib -static -fno-pie -no-pie -ffreestanding -fno-exceptions -fno-rtti -fno-stack-protector tests/debugger/target.cpp -o build/target32
for part in 1 2 3 4; do build/bin/debugger_check build/target32 $part; done
```

The Linux version has its own code to decode Microsoft's C++ names and to compress databases. This one compares both with Windows, so it only runs there. It takes any programs:

```powershell
cmake --build build --config Release --target same_check
build/bin/Release/same_check.exe build/bin/Release/velocity_dism.exe
```

On Linux, `gui_check`, `graph_check`, `codeview_check`, `search_check`, `constants_check`, `shapes_check`, `rebase_check`, `lines_check` and `tests/mcp/run.py` work the same way.

These six are only for Linux. The first compares what is read from Linux programs with `readelf` and `objdump`, and takes files and folders. The second does the round trip from above with GCC. The third does the same for functions with `try`/`catch` and destructors, where `source=subject` and `random=5` test other functions. The fourth checks the startup code and values that are moved with `push` and `pop`. The fifth invents random functions, compiles them with ten different settings, compiles their pseudocode again and checks that it gives the same results as the original. It prints the functions that don't, made as small as possible. Its numbers are the seeds, how many functions each seed makes and how many to print. The sixth invents obfuscated functions with hidden constants, fake branches into junk bytes and real checks that look the same, and checks that their pseudocode gives the same results, still has every real part and none of the fake ones. The options at the end go to the compiler, `-m32 -O2` tests 32-bit code:

```bash
cmake --build build --target macho_dump velocity_dism_cli
python3 tests/elf/run.py build/bin/macho_dump build/bin/velocity_dism
python3 tests/elf/roundtrip.py build/bin/velocity_dism_cli build/roundtrip -O2
python3 tests/elf/exceptions.py build/bin/velocity_dism_cli build/exceptions -O2
python3 tests/elf/stack.py build/bin/velocity_dism_cli build/stack
python3 tests/random/run.py build/bin/velocity_dism_cli build/random 1-4 40 10
python3 tests/tangled/run.py build/bin/velocity_dism_cli build/tangled 1-3 60 3
```

The scripts in `tests/pdb`, `tests/macho` and `tests/rtti` also need LLVM in `C:\Program Files\LLVM`.
