cmake_minimum_required(VERSION 3.25)

project(keepsync
  VERSION 0.2.0
  DESCRIPTION "Linker-GC-safe cross-binary keep-marker scanner and rule synthesizer"
  LANGUAGES C CXX
)

set(CMAKE_CXX_STANDARD 23)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)

option(KEEPSYNC_BUILD_CLI "Build the keepsync CLI when src/cli sources exist" ON)
option(KEEPSYNC_BUILD_TESTS "Build keepsync unit tests when tests sources exist" ON)
option(KEEPSYNC_ENABLE_SANITIZERS "Enable ASan + UBSan instrumentation" OFF)
option(KEEPSYNC_WARNINGS_AS_ERRORS "Treat warnings as errors for keepsync targets" OFF)

include(FetchContent)
include(CTest)

find_package(Threads REQUIRED)

# ---------------------------------------------------------------------------
# Compiler warning & sanitizer helpers
# ---------------------------------------------------------------------------
add_library(keepsync_compile_options INTERFACE)
target_compile_definitions(keepsync_compile_options INTERFACE
  KEEPSYNC_VERSION="${PROJECT_VERSION}"
)
if(WIN32)
  target_compile_definitions(keepsync_compile_options INTERFACE
    NOMINMAX
    WIN32_LEAN_AND_MEAN
  )
endif()

if(MSVC)
  target_compile_options(keepsync_compile_options INTERFACE
    /W4
    /utf-8
    /Zc:__cplusplus
    /permissive-
    /EHsc
    $<$<BOOL:${KEEPSYNC_WARNINGS_AS_ERRORS}>:/WX>
  )
else()
  target_compile_options(keepsync_compile_options INTERFACE
    -Wall
    -Wextra
    -Wpedantic
    $<$<CXX_COMPILER_ID:GNU>:-Wno-free-nonheap-object>
    $<$<BOOL:${KEEPSYNC_WARNINGS_AS_ERRORS}>:-Werror>
  )
  if(KEEPSYNC_ENABLE_SANITIZERS AND NOT WIN32)
    target_compile_options(keepsync_compile_options INTERFACE
      -fsanitize=address,undefined
      -fno-omit-frame-pointer
      -fno-optimize-sibling-calls
    )
    target_link_options(keepsync_compile_options INTERFACE
      -fsanitize=address,undefined
    )
  endif()
endif()

# ---------------------------------------------------------------------------
# Verified FetchContent declarations
# ---------------------------------------------------------------------------
FetchContent_Declare(
  highway
  URL https://github.com/google/highway/archive/refs/tags/1.4.0.tar.gz
  DOWNLOAD_EXTRACT_TIMESTAMP TRUE
)
set(HWY_ENABLE_TESTS OFF CACHE BOOL "" FORCE)
set(HWY_ENABLE_EXAMPLES OFF CACHE BOOL "" FORCE)
set(HWY_ENABLE_CONTRIB OFF CACHE BOOL "" FORCE)
set(HWY_ENABLE_INSTALL OFF CACHE BOOL "" FORCE)
set(BUILD_TESTING_SAVED "${BUILD_TESTING}")
set(BUILD_TESTING OFF)
if(WIN32 AND MSVC)
  set(ATOMICS_LOCK_FREE_INSTRUCTIONS 1 CACHE INTERNAL "Windows MSVC/Clang-CL provides lock-free atomics")
endif()
FetchContent_MakeAvailable(highway)
set(BUILD_TESTING "${BUILD_TESTING_SAVED}")

FetchContent_Declare(
  blake3
  URL https://github.com/BLAKE3-team/BLAKE3/archive/refs/tags/1.8.9.tar.gz
  SOURCE_SUBDIR c
  DOWNLOAD_EXTRACT_TIMESTAMP TRUE
)
set(BLAKE3_BUILD_SHARED OFF CACHE BOOL "" FORCE)
set(BLAKE3_FETCH_TBB OFF CACHE BOOL "" FORCE)
set(BLAKE3_USE_TBB OFF CACHE BOOL "" FORCE)
set(BUILD_SHARED_LIBS_SAVED "${BUILD_SHARED_LIBS}")
set(BUILD_SHARED_LIBS OFF)
FetchContent_MakeAvailable(blake3)
if(DEFINED BUILD_SHARED_LIBS_SAVED AND NOT "${BUILD_SHARED_LIBS_SAVED}" STREQUAL "")
  set(BUILD_SHARED_LIBS "${BUILD_SHARED_LIBS_SAVED}")
else()
  unset(BUILD_SHARED_LIBS)
endif()

FetchContent_Declare(
  CLI11
  URL https://github.com/CLIUtils/CLI11/archive/refs/tags/v2.7.2.tar.gz
  DOWNLOAD_EXTRACT_TIMESTAMP TRUE
)
set(CLI11_BUILD_TESTS OFF CACHE BOOL "" FORCE)
set(CLI11_BUILD_EXAMPLES OFF CACHE BOOL "" FORCE)
set(CLI11_BUILD_DOCS OFF CACHE BOOL "" FORCE)

FetchContent_Declare(
  tomlplusplus
  URL https://github.com/marzer/tomlplusplus/archive/refs/tags/v3.5.2.tar.gz
  DOWNLOAD_EXTRACT_TIMESTAMP TRUE
)
set(TOML_BUILD_TESTS OFF CACHE BOOL "" FORCE)
set(TOML_BUILD_EXAMPLES OFF CACHE BOOL "" FORCE)

FetchContent_Declare(
  nlohmann_json
  URL https://github.com/nlohmann/json/archive/refs/tags/v3.12.0.tar.gz
  DOWNLOAD_EXTRACT_TIMESTAMP TRUE
)
set(JSON_BuildTests OFF CACHE BOOL "" FORCE)
set(JSON_Install OFF CACHE BOOL "" FORCE)

FetchContent_Declare(
  googletest
  URL https://github.com/google/googletest/archive/refs/tags/v1.18.0.tar.gz
  DOWNLOAD_EXTRACT_TIMESTAMP TRUE
)
set(INSTALL_GTEST OFF CACHE BOOL "" FORCE)
set(gtest_force_shared_crt ON CACHE BOOL "" FORCE)

# Normalize BLAKE3 target name across CMake versions.
set(_ks_blake3_target "")
if(TARGET BLAKE3::blake3)
  set(_ks_blake3_target BLAKE3::blake3)
elseif(TARGET blake3)
  set(_ks_blake3_target blake3)
else()
  message(FATAL_ERROR "BLAKE3 target not found after FetchContent_MakeAvailable(blake3)")
endif()

# ---------------------------------------------------------------------------
# Stage-1: keepsync_foundation
# ---------------------------------------------------------------------------
add_library(keepsync_foundation STATIC
  src/base/hash.cpp
  src/io/mapped_file.cpp
  src/simd/needle_search.cpp
)
target_include_directories(keepsync_foundation
  PUBLIC
    "${CMAKE_CURRENT_SOURCE_DIR}/include"
  PRIVATE
    "${CMAKE_CURRENT_SOURCE_DIR}/src"
)
target_link_libraries(keepsync_foundation
  PUBLIC
    keepsync_compile_options
    Threads::Threads
  PRIVATE
    hwy
    ${_ks_blake3_target}
)
target_compile_features(keepsync_foundation PUBLIC cxx_std_23)
# Treat third-party Highway headers as SYSTEM to keep keepsync warnings clean.
get_target_property(_ks_hwy_inc hwy INTERFACE_INCLUDE_DIRECTORIES)
if(_ks_hwy_inc)
  target_include_directories(keepsync_foundation SYSTEM PRIVATE ${_ks_hwy_inc})
endif()

# ---------------------------------------------------------------------------
# Stage-2: keepsync_formats (activated when src/formats/*.cpp exist)
# ---------------------------------------------------------------------------
file(GLOB _ks_format_sources CONFIGURE_DEPENDS
  "${CMAKE_CURRENT_SOURCE_DIR}/src/formats/*.cpp"
)
if(_ks_format_sources)
  add_library(keepsync_formats STATIC ${_ks_format_sources})
  target_include_directories(keepsync_formats
    PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}/include"
  )
  target_link_libraries(keepsync_formats
    PUBLIC
      keepsync_foundation
      keepsync_compile_options
  )
  target_compile_features(keepsync_formats PUBLIC cxx_std_23)
endif()

# ---------------------------------------------------------------------------
# Stage-2: keepsync_base (activated when src/base/*.cpp besides hash.cpp exist)
# ---------------------------------------------------------------------------
file(GLOB _ks_base_sources CONFIGURE_DEPENDS
  "${CMAKE_CURRENT_SOURCE_DIR}/src/base/*.cpp"
)
list(REMOVE_ITEM _ks_base_sources "${CMAKE_CURRENT_SOURCE_DIR}/src/base/hash.cpp")
if(_ks_base_sources)
  FetchContent_MakeAvailable(tomlplusplus nlohmann_json)
  add_library(keepsync_base STATIC ${_ks_base_sources})
  target_include_directories(keepsync_base
    PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}/include"
  )
  target_link_libraries(keepsync_base
    PUBLIC
      keepsync_foundation
      keepsync_compile_options
      tomlplusplus::tomlplusplus
      nlohmann_json::nlohmann_json
  )
  if(TARGET keepsync_formats)
    target_link_libraries(keepsync_base PUBLIC keepsync_formats)
  endif()
  target_compile_features(keepsync_base PUBLIC cxx_std_23)
endif()

# ---------------------------------------------------------------------------
# Stage-2: keepsync_adapters (activated when src/adapters/*.cpp exist)
# ---------------------------------------------------------------------------
file(GLOB _ks_adapter_sources CONFIGURE_DEPENDS
  "${CMAKE_CURRENT_SOURCE_DIR}/src/adapters/*.cpp"
)
if(_ks_adapter_sources)
  FetchContent_MakeAvailable(nlohmann_json)
  add_library(keepsync_adapters STATIC ${_ks_adapter_sources})
  target_include_directories(keepsync_adapters
    PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}/include"
  )
  target_link_libraries(keepsync_adapters
    PUBLIC
      keepsync_foundation
      keepsync_compile_options
      nlohmann_json::nlohmann_json
  )
  if(TARGET keepsync_base)
    target_link_libraries(keepsync_adapters PUBLIC keepsync_base)
  endif()
  if(TARGET keepsync_formats)
    target_link_libraries(keepsync_adapters PUBLIC keepsync_formats)
  endif()
  target_compile_features(keepsync_adapters PUBLIC cxx_std_23)
endif()

# ---------------------------------------------------------------------------
# Stage-2: keepsync CLI (activated when src/cli/*.cpp exist)
# ---------------------------------------------------------------------------
file(GLOB _ks_cli_sources CONFIGURE_DEPENDS
  "${CMAKE_CURRENT_SOURCE_DIR}/src/cli/*.cpp"
)
if(KEEPSYNC_BUILD_CLI AND _ks_cli_sources)
  FetchContent_MakeAvailable(CLI11)
  add_executable(keepsync ${_ks_cli_sources})
  target_include_directories(keepsync
    PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/include"
  )
  target_link_libraries(keepsync
    PRIVATE
      keepsync_foundation
      keepsync_compile_options
      CLI11::CLI11
  )
  if(TARGET keepsync_formats)
    target_link_libraries(keepsync PRIVATE keepsync_formats)
  endif()
  if(TARGET keepsync_base)
    target_link_libraries(keepsync PRIVATE keepsync_base)
  endif()
  if(TARGET keepsync_adapters)
    target_link_libraries(keepsync PRIVATE keepsync_adapters)
  endif()
  target_compile_features(keepsync PRIVATE cxx_std_23)
endif()

# ---------------------------------------------------------------------------
# Stage-2: Unit tests (activated when tests/*.cpp exist)
# ---------------------------------------------------------------------------
file(GLOB_RECURSE _ks_test_sources CONFIGURE_DEPENDS
  "${CMAKE_CURRENT_SOURCE_DIR}/tests/*.cpp"
)
if(KEEPSYNC_BUILD_TESTS AND _ks_test_sources)
  set(_ks_bt_saved "${BUILD_TESTING}")
  set(BUILD_TESTING OFF)
  FetchContent_MakeAvailable(googletest)
  set(BUILD_TESTING "${_ks_bt_saved}")
  include(GoogleTest)

  add_executable(keepsync_tests ${_ks_test_sources})
  target_include_directories(keepsync_tests
    PRIVATE
      "${CMAKE_CURRENT_SOURCE_DIR}/include"
      "${CMAKE_CURRENT_SOURCE_DIR}/sdk/cpp"
  )
  target_link_libraries(keepsync_tests
    PRIVATE
      keepsync_foundation
      keepsync_compile_options
      GTest::gtest_main
  )
  if(TARGET keepsync_formats)
    target_link_libraries(keepsync_tests PRIVATE keepsync_formats)
  endif()
  if(TARGET keepsync_base)
    target_link_libraries(keepsync_tests PRIVATE keepsync_base)
  endif()
  if(TARGET keepsync_adapters)
    target_link_libraries(keepsync_tests PRIVATE keepsync_adapters)
  endif()
  target_compile_features(keepsync_tests PRIVATE cxx_std_23)
  gtest_discover_tests(keepsync_tests)
endif()
