# Velocity Dism

A disassembler and decompiler for Windows and Intel Mac programs, written in C++20. It opens 32-bit and 64-bit binaries, finds the functions, and shows them as a graph, as a listing of the whole image, or as C pseudocode.

You get two programs:

| Program | What it is |
| --- | --- |
| `velocity_dism.exe` | The app |
| `velocity_dism_cli.exe` | The same engine for the command line and scripts |

## Features

**Files**

- Windows PE files (`.exe`, `.dll`), 32-bit and 64-bit
- Mac Mach-O files (programs, `.dylib`, universal files) with Intel code
- PDB files: names, types, parameters and structures from the debug information. The app offers the matching PDB when it finds one
- Databases (`.veldb`) that keep your names, the base address, the PDB and the program itself in one file

**Views**

- Linear view of the whole image, every section included, not just the current function
- Control flow graph of a function
- Pseudocode with typed variables, strings, global names, structure offsets, loops and `switch`
- Up to three views side by side, with panels you can dock where you like
- Panels for functions, imports, exports, strings, segments, references, raw bytes and the structures a function uses

**Working in it**

- Rename functions, globals, variables and parameters
- Double click a name to go to it, with back and forward
- Go to any address, RVA or name
- Rebase the program: addresses and generated names follow
- Cross-references from code, data and `.pdata`
- Search for text, regular expressions, constants and byte patterns with `??`
- Show constants in hex or decimal
- Reset the pointer type of a variable
- C++ names are demangled
- Export all pseudocode to a `.c` file or the whole disassembly to a text file

**Speed**

- Analysis and export run on several threads. The default is half of your logical processors, change it in **Analysis > Threads...**

**MCP server**

- AI clients that speak MCP can read the program you have open, see [MCP server](#mcp-server)

## Build

You need:

- Windows 10 or 11
- Visual Studio with the **Desktop development with C++** workload. It is built and tested with Visual Studio 2026
- CMake 3.20 or newer (Visual Studio brings one)
- Git and an internet connection for the first configure. CMake downloads [Zydis](https://github.com/zyantific/zydis) 4.1.1 and the docking branch of [Dear ImGui](https://github.com/ocornut/imgui)

### Visual Studio

1. **File > Open > Folder...** and pick the folder with `CMakeLists.txt`.
2. Choose the **x64-release** configuration.
3. Pick `velocity_dism.exe` as the startup item and press F5, or use **Build > Build All**.

The programs end up in `out\build\x64-release\bin`.

### Command line

Run this in the folder with `CMakeLists.txt`:

```powershell
cmake -S . -B build
```

```powershell
cmake --build build --config Release --parallel
```

The programs end up in `build\bin\Release`. They need no other files, so you can copy them anywhere.

A 64-bit build opens 32-bit programs too, so there is no need for a 32-bit build.

### Without internet

If you already have the sources of Zydis (with its `dependencies/zycore` submodule) and Dear ImGui, point CMake at them and nothing is downloaded:

```powershell
cmake -S . -B build -DFETCHCONTENT_SOURCE_DIR_ZYDIS=C:/src/zydis -DFETCHCONTENT_SOURCE_DIR_IMGUI=C:/src/imgui
```

## Use the app

1. Start `velocity_dism.exe` and open a program with **File > Open...**, or pass the file on the command line.
2. Pick a function on the left. **Space** switches between graph and linear, **F5** shows the pseudocode.
3. **Ctrl+S** saves your work as a `.veldb`. Open that file, or the program again, to continue.

To add a PDB, use **File > Load PDB file...**. It stays in the database. You get a warning if the PDB belongs to a different build.

| Key | Action |
| --- | --- |
| G | Go to an address, RVA or name |
| Esc, Ctrl+Enter | Back, forward |
| Space | Graph / linear |
| F5, Tab | Pseudocode and back |
| N | Rename |
| X | References to the name under the cursor |
| Ctrl+X | References to the function |
| H | Constant in hex / decimal |
| Shift+F12 | Strings |
| Ctrl+F | Filter names or strings |
| Alt+T, Alt+I, Alt+B | Search text, a value, bytes |
| Ctrl+T, Ctrl+I, Ctrl+B | Find the next one |
| Alt+Up, Alt+Down | Previous / next highlighted word |
| Alt+Shift+Up, Alt+Shift+Down | Where a register is set / used |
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
| `--xrefs 0xVA` | References to an address |
| `--strings TEXT N` | Strings that contain a text |
| `--find-text`, `--find-regex`, `--find-value`, `--find-bytes` | Search the program |
| `--pdb FILE` | Use a PDB, `auto` takes the matching one next to the program |
| `--rebase 0xBASE` | Move the image first |
| `--rename 0xVA NAME` | Name an address |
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

There are 28 tools:

- **Overview:** `server_health`, `survey_binary`, `list_funcs`, `lookup_funcs`, `list_globals`, `imports`, `exports`
- **Code:** `decompile`, `disasm`, `analyze_function`, `basic_blocks`, `callees`, `callgraph`, `xrefs_to`
- **Search:** `find`, `find_regex`, `find_bytes`, `search_text`, `make_signature`
- **Data:** `get_bytes`, `get_int`, `get_string`, `get_global_value`, `int_convert`
- **The window:** `get_cursor`, `jump_to`, `rename`, `idb_save`

## Limits

- x86 and x86-64 only. Files with nothing but ARM code are refused with a message
- 32-bit Mac programs are read, but this is not tested
- No debugger, no patching, no scripting, and types can't be edited by hand
- Big programs need memory: one of 160 MB takes about 3.5 GB
- Pseudocode is a reconstruction. Check it against the disassembly when a detail matters

## Source

| Folder | Holds |
| --- | --- |
| `src/pe`, `src/macho`, `src/image` | Reading program files |
| `src/debug` | Reading PDB files |
| `src/disasm` | Decoding instructions with Zydis |
| `src/analysis` | Functions, references, strings, search, databases |
| `src/decompiler` | From instructions to pseudocode |
| `src/gui` | The app |
| `src/app` | The command line program |
| `src/mcp` | The MCP server |
| `tests` | Checks |

## Tests

The checks are not part of the normal build, so name the ones you want:

```powershell
cmake --build build --config Release --target gui_check --target graph_check --target codeview_check --target search_check --target pdb_dump --target macho_dump
```

The most useful one decompiles a library, compiles the pseudocode again and compares what both versions do. It needs Python and the Visual Studio compiler:

```powershell
python tests/roundtrip/run.py build/bin/Release/velocity_dism_cli.exe x64 build/roundtrip
```

This one starts the app and compares the MCP server's answers with the command line program. It uses the library the check above built. The file can't have its PDB next to it, because the app would stop and ask about it:

```powershell
python tests/mcp/run.py build/bin/Release build/roundtrip/subject.dll
```

The scripts in `tests/pdb` and `tests/macho` also need LLVM in `C:\Program Files\LLVM`.
