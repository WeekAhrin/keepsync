cmake_minimum_required(VERSION 3.25)

project(keepsync_cpp_jni_shader_demo LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 23)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

add_executable(keepsync_demo main.cpp)
target_include_directories(keepsync_demo PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/../../sdk/cpp")

if(MSVC)
  target_compile_options(keepsync_demo PRIVATE /O2 /Gy /W4 /WX /utf-8)
  target_link_options(keepsync_demo PRIVATE /OPT:REF /OPT:ICF)
else()
  target_compile_options(keepsync_demo PRIVATE -O3 -ffunction-sections -fdata-sections -Wall -Wextra -Wpedantic -Werror)
  if(APPLE)
    target_link_options(keepsync_demo PRIVATE -Wl,-dead_strip)
  else()
    target_link_options(keepsync_demo PRIVATE -Wl,--gc-sections)
  endif()
endif()

# Optional post-build sync integration (activates when keepsync CLI is installed or built).
include("${CMAKE_CURRENT_SOURCE_DIR}/../../integrations/cmake/KeepSync.cmake")
keepsync_enable_sync(keepsync_demo CONFIG "${CMAKE_CURRENT_SOURCE_DIR}/keepsync.toml")
keepsync_check_budgets(keepsync_demo CONFIG "${CMAKE_CURRENT_SOURCE_DIR}/keepsync.toml")
