cmake_minimum_required(VERSION 3.13)

project(SKInlineHook
  VERSION 1.0.0
  DESCRIPTION "Same-process inline hook and instrumentation library"
  LANGUAGES C CXX ASM)

list(APPEND CMAKE_MODULE_PATH "${PROJECT_SOURCE_DIR}/cmake")

include(options)
include(platform)
include(arch)
include(rules_presets)
include(compiler_options)

# The target-pair check must run before any build target is generated: an
# unsupported (OS, ARCH) pair fails immediately.
skihook_validate_target()

# Default rules (allowed forms per site, veneer range, literal alignment) are
# generated into a header at configure time, per (OS, ARCH).
skihook_generate_rules_header()

# Build-time capability switches go into a public header: whether an API exists
# must be decidable by callers at compile time.
configure_file(
  "${PROJECT_SOURCE_DIR}/cmake/config.h.in"
  "${CMAKE_BINARY_DIR}/generated/skihook/config.h"
  @ONLY)

add_subdirectory(src)

include(install_rules)
