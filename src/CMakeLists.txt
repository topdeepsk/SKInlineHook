# Source files are listed using the "only the current platform + current architecture" rule.
add_library(skihook
  api/skihook.cpp
  core/interceptor.cpp
  core/rules_store.cpp
  core/memory/code_buffer.cpp
  core/memory/code_patcher.cpp
  core/memory/code_pool.cpp
  core/memory/maps_parser.cpp
  core/memory/near_allocator.cpp
  core/memory/page_allocator.cpp
  core/memory/prot_derive.cpp
  core/memory/protection_registry.cpp
  core/memory/veneer_arena.cpp
  # The routing flow is architecture-independent; only the site rules (SiteOps)
  # vary with the instruction set (see site_ops.h).
  core/routing/inline_hook_routing.cpp
  core/routing/site_registry.cpp
  core/routing/veneer_cache.cpp
  arch/arch_registry.cpp)

# Primitive implementations: compile only the current platform directory.
# Linux and Android share the POSIX implementation.
if(SKIHOOK_OS_DIR STREQUAL "windows")
  target_sources(skihook PRIVATE platform/windows/raw_memory_win.cpp)
elseif(SKIHOOK_OS_DIR STREQUAL "posix")
  target_sources(skihook PRIVATE platform/posix/raw_memory_posix.cpp)
endif()

# Architecture-specific implementations: only the current architecture directory is
# compiled. The decoder / relocator are pure data transforms containing no platform
# headers or inline assembly, so they compile even on a different host architecture
# (no dependency on the target platform).
#
# The x86 family's **length decode engine and encoding tables** are shared by x86 and
# x86-64 (see arch/x86/common/); both architecture branches must compile it in: there
# is only one copy of the tables and engine, and mode differences are expressed by the
# Mode parameter.
set(SKIHOOK_X86_COMMON_SOURCES
  arch/x86/common/decode_table.cpp
  arch/x86/common/x86_length.cpp
  arch/x86/common/prefix.cpp)

if(SKIHOOK_ARCH_DIR STREQUAL "x64")
  target_sources(skihook PRIVATE
    ${SKIHOOK_X86_COMMON_SOURCES}
    arch/x64/decoder/decoder.cpp
    arch/x64/relocator/ir.cpp
    arch/x64/relocator/layout.cpp
    arch/x64/x64_arch.cpp
    arch/x64/x64_site.cpp
    arch/x64/trampoline.cpp)
endif()

if(SKIHOOK_ARCH_DIR STREQUAL "x86")
  target_sources(skihook PRIVATE
    ${SKIHOOK_X86_COMMON_SOURCES}
    arch/x86/decoder/decoder.cpp
    arch/x86/relocator/ir.cpp
    arch/x86/relocator/layout.cpp
    arch/x86/x86_arch.cpp
    arch/x86/x86_site.cpp
    arch/x86/trampoline.cpp)
endif()

# The arm64 decoder / relocator likewise compile only for the current architecture
# directory; they contain no platform headers and compile standalone on any host
# architecture (no target-platform-specific code).
if(SKIHOOK_ARCH_DIR STREQUAL "arm64")
  target_sources(skihook PRIVATE
    arch/arm64/decoder/decoder.cpp
    arch/arm64/decoder/decode_table.cpp
    arch/arm64/relocator/ir.cpp
    arch/arm64/relocator/layout.cpp
    arch/arm64/arm64_arch.cpp
    arch/arm64/arm64_site.cpp
    arch/arm64/trampoline.cpp)
endif()

# The arm32 decoder / relocator are likewise pure data transforms (both A32 and T32
# live here); they contain no platform headers and compile standalone on any host
# architecture.
if(SKIHOOK_ARCH_DIR STREQUAL "arm")
  target_sources(skihook PRIVATE
    arch/arm/decoder/decoder.cpp
    arch/arm/relocator/ir.cpp
    arch/arm/relocator/layout.cpp
    arch/arm/arm_arch.cpp
    arch/arm/arm_site.cpp
    arch/arm/trampoline.cpp)
endif()

add_library(skihook::skihook ALIAS skihook)

target_include_directories(skihook
  PUBLIC
    $<BUILD_INTERFACE:${PROJECT_SOURCE_DIR}/include>
    $<BUILD_INTERFACE:${CMAKE_BINARY_DIR}/generated>
    $<INSTALL_INTERFACE:include>
  PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR})

target_compile_features(skihook PUBLIC cxx_std_17)

skihook_set_warnings(skihook)

if(BUILD_SHARED_LIBS)
  target_compile_definitions(skihook PUBLIC SKIHOOK_USE_SHARED=1)
  target_compile_definitions(skihook PRIVATE SKIHOOK_BUILD_SHARED=1)
endif()

if(SKIHOOK_ENABLE_LOG)
  # The logging implementation is compiled only when the option is on; symbols and
  # macros are propagated to callers through INTERFACE definitions.
  target_sources(skihook PRIVATE core/diag/log.cpp)
  target_compile_definitions(skihook PUBLIC SKIHOOK_LOG_ENABLED=1)
endif()

# Instruction instrumentation: when off, neither the bridge emission nor the dispatch is
# compiled, and the C symbol skihook_instrument does not exist either (not declared in
# the headers, not exported by the library, so callers fail at compile/link time); when
# on, the dispatch source below and the current architecture's bridge are added.
if(SKIHOOK_ENABLE_INSTRUMENT)
  target_compile_definitions(skihook PRIVATE SKIHOOK_INSTRUMENT_ENABLED=1)
  target_sources(skihook PRIVATE
    core/instrument/instrument_dispatch.cpp)

  if(SKIHOOK_ARCH_DIR STREQUAL "x64")
    target_sources(skihook PRIVATE arch/x64/instrument_bridge.cpp)
  elseif(SKIHOOK_ARCH_DIR STREQUAL "x86")
    target_sources(skihook PRIVATE arch/x86/instrument_bridge.cpp)
  elseif(SKIHOOK_ARCH_DIR STREQUAL "arm64")
    target_sources(skihook PRIVATE arch/arm64/instrument_bridge.cpp)
  elseif(SKIHOOK_ARCH_DIR STREQUAL "arm")
    target_sources(skihook PRIVATE arch/arm/instrument_bridge.cpp)
  endif()

  # Only decides "whether vector registers are exposed to the handler"; the bridge
  # always saves/restores the hardware values.
  if(SKIHOOK_FULL_FP_CONTEXT)
    target_compile_definitions(skihook PRIVATE SKIHOOK_FULL_FP_CONTEXT=1)
  endif()
endif()
