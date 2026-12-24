cmake_minimum_required(VERSION 3.20)
project(VelocityDism LANGUAGES C CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_C_STANDARD 11)

if(NOT CMAKE_BUILD_TYPE AND NOT CMAKE_CONFIGURATION_TYPES)
  set(CMAKE_BUILD_TYPE Release CACHE STRING "Build type" FORCE)
endif()

if(MSVC)
  add_compile_options(/MP /utf-8 /EHsc /W3 /Zc:__cplusplus /permissive-)
  add_compile_definitions(_CRT_SECURE_NO_WARNINGS NOMINMAX WIN32_LEAN_AND_MEAN $<$<CONFIG:Debug>:_ITERATOR_DEBUG_LEVEL=0>)
  if(CMAKE_SIZEOF_VOID_P EQUAL 4)
    add_compile_options(/wd4244)
    add_link_options(/LARGEADDRESSAWARE /STACK:16777216)
  else()
    add_link_options(/STACK:33554432)
  endif()
  set(CMAKE_MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>")
endif()

include(FetchContent)
set(ZYDIS_BUILD_TOOLS    OFF CACHE BOOL "" FORCE)
set(ZYDIS_BUILD_EXAMPLES OFF CACHE BOOL "" FORCE)
set(ZYDIS_BUILD_DOXYGEN  OFF CACHE BOOL "" FORCE)
set(ZYAN_ZYCORE_FORCE_SHARED_CRT OFF CACHE BOOL "" FORCE)

FetchContent_Declare(
  zydis
  GIT_REPOSITORY https://github.com/zyantific/zydis.git
  GIT_TAG        v4.1.1
  GIT_SHALLOW    TRUE
)
FetchContent_MakeAvailable(zydis)

FetchContent_Declare(
  imgui
  GIT_REPOSITORY https://github.com/ocornut/imgui.git
  GIT_TAG        docking
  GIT_SHALLOW    TRUE
)
FetchContent_GetProperties(imgui)
if(NOT imgui_POPULATED)
  FetchContent_Populate(imgui)
endif()

set(IMGUI_DIR "${imgui_SOURCE_DIR}")
if(WIN32)
  set(IMGUI_BACKENDS
    ${IMGUI_DIR}/backends/imgui_impl_win32.cpp
    ${IMGUI_DIR}/backends/imgui_impl_dx11.cpp)
  set(IMGUI_LIBRARIES d3d11 dxgi)
else()
  find_package(SDL3 3.4 REQUIRED CONFIG)
  set(IMGUI_BACKENDS
    ${IMGUI_DIR}/backends/imgui_impl_sdl3.cpp
    ${IMGUI_DIR}/backends/imgui_impl_sdlrenderer3.cpp)
  set(IMGUI_LIBRARIES SDL3::SDL3)
endif()
add_library(imgui STATIC
  ${IMGUI_DIR}/imgui.cpp
  ${IMGUI_DIR}/imgui_demo.cpp
  ${IMGUI_DIR}/imgui_draw.cpp
  ${IMGUI_DIR}/imgui_tables.cpp
  ${IMGUI_DIR}/imgui_widgets.cpp
  ${IMGUI_BACKENDS}
)
target_include_directories(imgui PUBLIC ${IMGUI_DIR} ${IMGUI_DIR}/backends)
target_link_libraries(imgui PUBLIC ${IMGUI_LIBRARIES})

file(GLOB_RECURSE VELOCITY_DISM_CORE_SOURCES CONFIGURE_DEPENDS
  "${CMAKE_SOURCE_DIR}/src/*.cpp")
list(FILTER VELOCITY_DISM_CORE_SOURCES EXCLUDE REGEX ".*/app/.*")
list(FILTER VELOCITY_DISM_CORE_SOURCES EXCLUDE REGEX ".*/gui/.*")
if(WIN32)
  set(DEBUGGER_SOURCE Windows)
elseif(CMAKE_SYSTEM_NAME STREQUAL "Linux" AND CMAKE_SYSTEM_PROCESSOR MATCHES "^(x86_64|AMD64)$" AND CMAKE_SIZEOF_VOID_P EQUAL 8)
  set(DEBUGGER_SOURCE Linux)
else()
  set(DEBUGGER_SOURCE None)
endif()
list(FILTER VELOCITY_DISM_CORE_SOURCES EXCLUDE REGEX ".*/debugger/(Windows|Linux|None).cpp")
list(APPEND VELOCITY_DISM_CORE_SOURCES "${CMAKE_SOURCE_DIR}/src/debugger/${DEBUGGER_SOURCE}.cpp")

add_library(velocity_dism_core STATIC ${VELOCITY_DISM_CORE_SOURCES})
target_include_directories(velocity_dism_core PUBLIC "${CMAKE_SOURCE_DIR}/src")
target_link_libraries(velocity_dism_core PUBLIC Zydis)
if(WIN32)
  target_link_libraries(velocity_dism_core PUBLIC cabinet ws2_32)
endif()

find_package(Threads REQUIRED)
target_link_libraries(velocity_dism_core PUBLIC Threads::Threads)

add_executable(velocity_dism_cli "${CMAKE_SOURCE_DIR}/src/app/main.cpp")
target_link_libraries(velocity_dism_cli PRIVATE velocity_dism_core)

set_target_properties(velocity_dism_cli PROPERTIES
  RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/bin")

if(WIN32)
  set(MODULE_SOURCE "${CMAKE_SOURCE_DIR}/src/gui/ModuleWindows.cpp")
  set(WINDOW_SOURCES "${CMAKE_SOURCE_DIR}/src/gui/Window.cpp" "${CMAKE_SOURCE_DIR}/assets/velocity.rc")
else()
  set(MODULE_SOURCE "${CMAKE_SOURCE_DIR}/src/gui/ModuleLinux.cpp")
  set(WINDOW_SOURCES "${CMAKE_SOURCE_DIR}/src/gui/WindowSdl.cpp")
endif()

add_executable(velocity_dism WIN32
  "${CMAKE_SOURCE_DIR}/src/gui/GuiMain.cpp"
  "${CMAKE_SOURCE_DIR}/src/gui/App.cpp"
  "${CMAKE_SOURCE_DIR}/src/gui/Debug.cpp"
  "${CMAKE_SOURCE_DIR}/src/gui/Dialogs.cpp"
  "${CMAKE_SOURCE_DIR}/src/gui/Mcp.cpp"
  "${CMAKE_SOURCE_DIR}/src/gui/Panels.cpp"
  "${CMAKE_SOURCE_DIR}/src/gui/Plugins.cpp"
  "${CMAKE_SOURCE_DIR}/src/gui/Search.cpp"
  "${CMAKE_SOURCE_DIR}/src/gui/Logo.cpp"
  "${CMAKE_SOURCE_DIR}/src/gui/CodeView.cpp"
  "${CMAKE_SOURCE_DIR}/src/gui/Graph.cpp"
  "${CMAKE_SOURCE_DIR}/src/gui/GraphView.cpp"
  "${CMAKE_SOURCE_DIR}/src/gui/Numbers.cpp"
  "${CMAKE_SOURCE_DIR}/src/gui/Theme.cpp"
  ${MODULE_SOURCE}
  ${WINDOW_SOURCES})
target_link_libraries(velocity_dism PRIVATE velocity_dism_core imgui ${CMAKE_DL_LIBS})
if(WIN32)
  target_link_libraries(velocity_dism PRIVATE dwmapi)
endif()
target_include_directories(velocity_dism PRIVATE "${CMAKE_SOURCE_DIR}/sdk")

set_target_properties(velocity_dism PROPERTIES
  RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/bin")

add_subdirectory(sdk/sig_maker)
set_target_properties(sig_maker PROPERTIES
  LIBRARY_OUTPUT_DIRECTORY "$<TARGET_FILE_DIR:velocity_dism>/plugins")

add_executable(graph_check EXCLUDE_FROM_ALL
  "${CMAKE_SOURCE_DIR}/tests/graph/check.cpp"
  "${CMAKE_SOURCE_DIR}/src/gui/Graph.cpp")
target_link_libraries(graph_check PRIVATE velocity_dism_core)
set_target_properties(graph_check PROPERTIES
  RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/bin")

add_executable(codeview_check EXCLUDE_FROM_ALL
  "${CMAKE_SOURCE_DIR}/tests/codeview/check.cpp"
  "${CMAKE_SOURCE_DIR}/src/gui/CodeView.cpp"
  "${CMAKE_SOURCE_DIR}/src/gui/Numbers.cpp"
  "${CMAKE_SOURCE_DIR}/src/gui/Theme.cpp"
  ${MODULE_SOURCE})
target_link_libraries(codeview_check PRIVATE velocity_dism_core imgui ${CMAKE_DL_LIBS})
set_target_properties(codeview_check PROPERTIES
  RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/bin")

add_executable(gui_check EXCLUDE_FROM_ALL
  "${CMAKE_SOURCE_DIR}/tests/gui/check.cpp"
  "${CMAKE_SOURCE_DIR}/src/gui/Debug.cpp"
  "${CMAKE_SOURCE_DIR}/src/gui/Dialogs.cpp"
  "${CMAKE_SOURCE_DIR}/src/gui/Mcp.cpp"
  "${CMAKE_SOURCE_DIR}/src/gui/Panels.cpp"
  "${CMAKE_SOURCE_DIR}/src/gui/Plugins.cpp"
  "${CMAKE_SOURCE_DIR}/src/gui/Search.cpp"
  "${CMAKE_SOURCE_DIR}/src/gui/CodeView.cpp"
  "${CMAKE_SOURCE_DIR}/src/gui/Graph.cpp"
  "${CMAKE_SOURCE_DIR}/src/gui/GraphView.cpp"
  "${CMAKE_SOURCE_DIR}/src/gui/Numbers.cpp"
  "${CMAKE_SOURCE_DIR}/src/gui/Theme.cpp"
  ${MODULE_SOURCE})
target_link_libraries(gui_check PRIVATE velocity_dism_core imgui ${CMAKE_DL_LIBS})
target_sources(gui_check PRIVATE "${CMAKE_SOURCE_DIR}/tests/plugins/sigs.cpp")
target_include_directories(gui_check PRIVATE "${CMAKE_SOURCE_DIR}/sdk" "${CMAKE_SOURCE_DIR}/tests")
add_library(probe MODULE EXCLUDE_FROM_ALL "${CMAKE_SOURCE_DIR}/tests/plugins/probe.cpp")
target_include_directories(probe PRIVATE "${CMAKE_SOURCE_DIR}/sdk")
set_target_properties(probe PROPERTIES
  LIBRARY_OUTPUT_DIRECTORY "$<TARGET_FILE_DIR:gui_check>/test_plugins")
add_dependencies(gui_check probe sig_maker)
set_target_properties(probe PROPERTIES PREFIX "")
if(CMAKE_CXX_COMPILER_ID STREQUAL "GNU")
  target_compile_options(probe PRIVATE -fno-gnu-unique)
endif()
set_target_properties(gui_check PROPERTIES
  RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/bin")

if(NOT DEBUGGER_SOURCE STREQUAL "None")
  add_executable(debugger_target EXCLUDE_FROM_ALL "${CMAKE_SOURCE_DIR}/tests/debugger/target.cpp")
  set_target_properties(debugger_target PROPERTIES
    RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/bin")
  if(WIN32)
    target_compile_options(debugger_target PRIVATE /GS-)
  else()
    target_link_libraries(debugger_target PRIVATE Threads::Threads ${CMAKE_DL_LIBS})
    add_library(debugger_library MODULE EXCLUDE_FROM_ALL "${CMAKE_SOURCE_DIR}/tests/debugger/target.cpp")
    target_compile_definitions(debugger_library PRIVATE LIBRARY)
    set_target_properties(debugger_library PROPERTIES PREFIX "" OUTPUT_NAME debugger_target
      LIBRARY_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/bin")
    add_dependencies(debugger_target debugger_library)
  endif()
  add_executable(debugger_check EXCLUDE_FROM_ALL "${CMAKE_SOURCE_DIR}/tests/debugger/check.cpp")
  target_link_libraries(debugger_check PRIVATE velocity_dism_core)
  add_dependencies(debugger_check debugger_target)
  set_target_properties(debugger_check PROPERTIES
    RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/bin")
  add_dependencies(gui_check debugger_target)
endif()

if(WIN32)
  add_executable(same_check EXCLUDE_FROM_ALL "${CMAKE_SOURCE_DIR}/tests/same/check.cpp")
  target_link_libraries(same_check PRIVATE velocity_dism_core)
  set_target_properties(same_check PROPERTIES
    RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/bin")
endif()

add_executable(shapes_check EXCLUDE_FROM_ALL "${CMAKE_SOURCE_DIR}/tests/shapes/check.cpp")
target_link_libraries(shapes_check PRIVATE velocity_dism_core)
set_target_properties(shapes_check PROPERTIES RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/bin")

add_executable(lines_check EXCLUDE_FROM_ALL "${CMAKE_SOURCE_DIR}/tests/lines/check.cpp")
target_link_libraries(lines_check PRIVATE velocity_dism_core)
set_target_properties(lines_check PROPERTIES
  RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/bin")

add_executable(search_check EXCLUDE_FROM_ALL
  "${CMAKE_SOURCE_DIR}/tests/search/check.cpp"
  "${CMAKE_SOURCE_DIR}/src/gui/Numbers.cpp")
target_link_libraries(search_check PRIVATE velocity_dism_core)
set_target_properties(search_check PROPERTIES
  RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/bin")

add_executable(rebase_check EXCLUDE_FROM_ALL
  "${CMAKE_SOURCE_DIR}/tests/rebase/check.cpp")
target_link_libraries(rebase_check PRIVATE velocity_dism_core)
set_target_properties(rebase_check PROPERTIES
  RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/bin")

add_executable(constants_check EXCLUDE_FROM_ALL
  "${CMAKE_SOURCE_DIR}/tests/constants/check.cpp")
target_link_libraries(constants_check PRIVATE velocity_dism_core)
set_target_properties(constants_check PROPERTIES
  RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/bin")

add_executable(demangle_check EXCLUDE_FROM_ALL
  "${CMAKE_SOURCE_DIR}/tests/demangle/check.cpp")
target_link_libraries(demangle_check PRIVATE velocity_dism_core)
set_target_properties(demangle_check PROPERTIES
  RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/bin")

add_executable(macho_dump EXCLUDE_FROM_ALL
  "${CMAKE_SOURCE_DIR}/tests/macho/dump.cpp")
target_link_libraries(macho_dump PRIVATE velocity_dism_core)
set_target_properties(macho_dump PROPERTIES
  RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/bin")
add_executable(pdb_dump EXCLUDE_FROM_ALL
  "${CMAKE_SOURCE_DIR}/tests/pdb/dump.cpp")
target_link_libraries(pdb_dump PRIVATE velocity_dism_core)
set_target_properties(pdb_dump PROPERTIES
  RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/bin")
