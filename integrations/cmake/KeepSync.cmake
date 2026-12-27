# KeepSync CMake Integration Module
#
# Provides:
#   - keepsync_find_cli(<out_var>)
#   - keepsync_enable_sync(<target> CONFIG <toml> [PRUNE_SHADERS]
#                          [VERIFY_DEX <dex>] [MAPPING <txt>] [EXTRA_ARGS ...])
#   - keepsync_check_budgets(<target> CONFIG <toml> [DEX <dex>] [EXTRA_ARGS ...])
#
# Compatible with Linux, macOS, and Windows (MSVC / Clang-CL / MinGW).

include_guard(GLOBAL)

include(CMakeParseArguments)

# Locate the keepsync / keepsync.exe CLI binary.
function(keepsync_find_cli out_var)
  if(TARGET keepsync::keepsync)
    set(${out_var} "$<TARGET_FILE:keepsync::keepsync>" PARENT_SCOPE)
    return()
  endif()
  if(TARGET keepsync)
    set(${out_var} "$<TARGET_FILE:keepsync>" PARENT_SCOPE)
    return()
  endif()

  if(DEFINED KEEPSYNC_CLI AND EXISTS "${KEEPSYNC_CLI}")
    set(${out_var} "${KEEPSYNC_CLI}" PARENT_SCOPE)
    return()
  endif()

  find_program(_keepsync_exe
    NAMES keepsync keepsync.exe
    HINTS
      "${CMAKE_CURRENT_FUNCTION_LIST_DIR}/../../bin"
      "${CMAKE_CURRENT_FUNCTION_LIST_DIR}/../../../bin"
      "${CMAKE_CURRENT_FUNCTION_LIST_DIR}/../../build/release"
      "${CMAKE_CURRENT_FUNCTION_LIST_DIR}/../../build/windows-msvc-release/Release"
      "${CMAKE_CURRENT_FUNCTION_LIST_DIR}/../../build/windows-clang-release"
      "${CMAKE_CURRENT_FUNCTION_LIST_DIR}/../../build/macos-release"
      "$ENV{KEEPSYNC_HOME}/bin"
      "$ENV{HOME}/.local/bin"
      "$ENV{LOCALAPPDATA}/keepsync/bin"
      "$ENV{ProgramFiles}/keepsync/bin"
  )

  if(_keepsync_exe)
    set(${out_var} "${_keepsync_exe}" PARENT_SCOPE)
  else()
    set(${out_var} "" PARENT_SCOPE)
  endif()
endfunction()

# Run `keepsync sync` as a POST_BUILD step on <target>.
#
# Usage:
#   keepsync_enable_sync(my_app
#     CONFIG "${CMAKE_CURRENT_SOURCE_DIR}/keepsync.toml"
#     [PRUNE_SHADERS]
#     [VERIFY_DEX "${CMAKE_BINARY_DIR}/classes.dex"]
#     [MAPPING "${CMAKE_BINARY_DIR}/mapping.txt"]
#     [EXTRA_ARGS --strict]
#   )
function(keepsync_enable_sync target)
  if(NOT TARGET "${target}")
    message(FATAL_ERROR "keepsync_enable_sync: target '${target}' does not exist")
  endif()

  set(options PRUNE_SHADERS)
  set(one_value_args CONFIG VERIFY_DEX MAPPING CLI)
  set(multi_value_args EXTRA_ARGS)
  cmake_parse_arguments(KS "${options}" "${one_value_args}" "${multi_value_args}" ${ARGN})

  if(NOT KS_CONFIG)
    message(FATAL_ERROR "keepsync_enable_sync: CONFIG <keepsync.toml> is required")
  endif()

  if(KS_CLI)
    set(_cli "${KS_CLI}")
  else()
    keepsync_find_cli(_cli)
  endif()

  if(NOT _cli)
    message(WARNING
      "keepsync_enable_sync(${target}): keepsync CLI not found. "
      "Set KEEPSYNC_CLI or install keepsync/keepsync.exe onto PATH."
    )
    return()
  endif()

  set(_cmd "${_cli}" sync --config "${KS_CONFIG}")
  if(KS_PRUNE_SHADERS)
    list(APPEND _cmd --prune-shaders)
  endif()
  if(KS_VERIFY_DEX)
    list(APPEND _cmd --verify-dex "${KS_VERIFY_DEX}")
  endif()
  if(KS_MAPPING)
    list(APPEND _cmd --mapping "${KS_MAPPING}")
  endif()
  if(KS_EXTRA_ARGS)
    list(APPEND _cmd ${KS_EXTRA_ARGS})
  endif()

  add_custom_command(TARGET "${target}" POST_BUILD
    COMMAND ${_cmd} "$<TARGET_FILE:${target}>"
    COMMENT "[keepsync] Syncing keep markers for ${target}"
    VERBATIM
  )
endfunction()

# Add a CTest / custom target budget check (`keepsync check`) for <target>.
#
# Usage:
#   keepsync_check_budgets(my_app
#     CONFIG "${CMAKE_CURRENT_SOURCE_DIR}/keepsync.toml"
#     [DEX "${CMAKE_BINARY_DIR}/classes.dex"]
#     [EXTRA_ARGS ...]
#   )
function(keepsync_check_budgets target)
  if(NOT TARGET "${target}")
    message(FATAL_ERROR "keepsync_check_budgets: target '${target}' does not exist")
  endif()

  set(options)
  set(one_value_args CONFIG DEX CLI)
  set(multi_value_args EXTRA_ARGS)
  cmake_parse_arguments(KS "${options}" "${one_value_args}" "${multi_value_args}" ${ARGN})

  if(NOT KS_CONFIG)
    message(FATAL_ERROR "keepsync_check_budgets: CONFIG <keepsync.toml> is required")
  endif()

  if(KS_CLI)
    set(_cli "${KS_CLI}")
  else()
    keepsync_find_cli(_cli)
  endif()

  if(NOT _cli)
    message(WARNING
      "keepsync_check_budgets(${target}): keepsync CLI not found. "
      "Set KEEPSYNC_CLI or install keepsync/keepsync.exe onto PATH."
    )
    return()
  endif()

  set(_cmd "${_cli}" check "$<TARGET_FILE:${target}>" --config "${KS_CONFIG}")
  if(KS_DEX)
    list(APPEND _cmd --dex "${KS_DEX}")
  endif()
  if(KS_EXTRA_ARGS)
    list(APPEND _cmd ${KS_EXTRA_ARGS})
  endif()

  set(_check_target "${target}_keepsync_budget")
  if(NOT TARGET "${_check_target}")
    add_custom_target("${_check_target}"
      COMMAND ${_cmd}
      DEPENDS "${target}"
      COMMENT "[keepsync] Checking binary size budgets for ${target}"
      VERBATIM
    )
  endif()

  if(BUILD_TESTING)
    add_test(NAME "${target}.keepsync_budget" COMMAND ${_cmd})
  endif()
endfunction()
