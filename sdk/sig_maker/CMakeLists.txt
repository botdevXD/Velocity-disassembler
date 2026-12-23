cmake_minimum_required(VERSION 3.20)
project(sig_maker LANGUAGES CXX)

if(NOT CMAKE_BUILD_TYPE AND NOT CMAKE_CONFIGURATION_TYPES)
  set(CMAKE_BUILD_TYPE Release)
endif()
if(NOT CMAKE_MSVC_RUNTIME_LIBRARY)
  set(CMAKE_MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>")
endif()

add_library(sig_maker MODULE sig_maker.cpp)
target_compile_features(sig_maker PRIVATE cxx_std_17)
target_include_directories(sig_maker PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/..")
set_target_properties(sig_maker PROPERTIES PREFIX "")
