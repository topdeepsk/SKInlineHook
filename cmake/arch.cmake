# Architecture detection.
#
# The decision is based on the target architecture the compiler actually emits, not
# on a string from CMake.
#
# CMAKE_SYSTEM_PROCESSOR only reflects the target when a toolchain file is supplied
# (a real cross build); in a native build project() fills it with the *host*
# architecture. The following legitimate build setups therefore all read the host
# value AMD64, and deciding on the string alone would compile an x86 target as x64:
#  - pointing CMAKE_C(XX)_COMPILER straight at a wrapper such as
#     i686-w64-mingw32-clang, without a toolchain file;
#  - the MSVC generator with -A Win32 (CMAKE_SYSTEM_PROCESSOR stays AMD64).
# The consequence is not an error but shipping arch/x64 sources inside a 32-bit
# artifact while rules_defaults.h claims SKIHOOK_TARGET_ARCH_X64: a self-contradictory
# library that only blows up at run time. It has to be caught here.
#
# So the compiler is first asked to report its own architecture through preprocessor
# macros (compile only, no link, which also works for cross targets); string matching
# is only a fallback when the probe cannot run. If the two disagree the compiler wins
# and a notice is printed.
include(CheckCSourceCompiles)

# The probe compiles but does not link: cross-building for Android / Linux must not
# require a working target linker or runtime.
set(_skihook_try_type_saved "${CMAKE_TRY_COMPILE_TARGET_TYPE}")
set(CMAKE_TRY_COMPILE_TARGET_TYPE STATIC_LIBRARY)

check_c_source_compiles("
#if !defined(_M_X64) && !defined(__x86_64__) && !defined(__amd64__)
#error not x64
#endif
int skihook_arch_probe(void) { return 0; }
" SKIHOOK_PROBE_ARCH_X64)

check_c_source_compiles("
#if !defined(_M_IX86) && !defined(__i386__) && !defined(_X86_)
#error not x86
#endif
int skihook_arch_probe(void) { return 0; }
" SKIHOOK_PROBE_ARCH_X86)

check_c_source_compiles("
#if !defined(_M_ARM64) && !defined(__aarch64__)
#error not arm64
#endif
int skihook_arch_probe(void) { return 0; }
" SKIHOOK_PROBE_ARCH_ARM64)

check_c_source_compiles("
#if !defined(_M_ARM) && !defined(__arm__)
#error not arm
#endif
int skihook_arch_probe(void) { return 0; }
" SKIHOOK_PROBE_ARCH_ARM)

# Restore: this variable affects every later try_compile in the project, so it must
# not be left in probe state.
set(CMAKE_TRY_COMPILE_TARGET_TYPE "${_skihook_try_type_saved}")
unset(_skihook_try_type_saved)

# What the compiler reported. The four probes are mutually exclusive, so the first
# match wins.
set(_skihook_probed_arch "")
foreach(_skihook_candidate X64 X86 ARM64 ARM)
  if(SKIHOOK_PROBE_ARCH_${_skihook_candidate})
    set(_skihook_probed_arch "${_skihook_candidate}")
    break()
  endif()
endforeach()

# What the string variable says. CMAKE_SYSTEM_PROCESSOR is spelled inconsistently
# across cross builds and some generators, so both the Windows spelling
# (AMD64/ARM64) and the Unix spelling (x86_64/aarch64) are accepted.
set(_skihook_processor "${CMAKE_SYSTEM_PROCESSOR}")
if(NOT _skihook_processor)
  set(_skihook_processor "${CMAKE_HOST_SYSTEM_PROCESSOR}")
endif()
string(TOLOWER "${_skihook_processor}" _skihook_processor)

if(_skihook_processor MATCHES "^(arm64|aarch64)$")
  set(_skihook_declared_arch ARM64)
elseif(_skihook_processor MATCHES "^(arm|armv7|armv7-a|armv7l|armeabi-v7a)$")
  set(_skihook_declared_arch ARM)
elseif(_skihook_processor MATCHES "^(x86_64|amd64|x64)$")
  set(_skihook_declared_arch X64)
elseif(_skihook_processor MATCHES "^(i[3-6]86|x86|ia32|win32)$")
  set(_skihook_declared_arch X86)
else()
  set(_skihook_declared_arch "")
endif()

if(_skihook_probed_arch)
  set(SKIHOOK_ARCH "${_skihook_probed_arch}")
  if(_skihook_declared_arch AND NOT _skihook_declared_arch STREQUAL SKIHOOK_ARCH)
    # A mismatch means CMAKE_SYSTEM_PROCESSOR does not describe the artifact
    # architecture (the normal case for native builds). The artifact architecture is
    # decided by the compiler, so the probe wins, but say so explicitly to avoid the
    # impression that the variable took effect.
    message(STATUS
      "SKInlineHook: compiler targets ${SKIHOOK_ARCH} while CMAKE_SYSTEM_PROCESSOR "
      "reports '${CMAKE_SYSTEM_PROCESSOR}'; using ${SKIHOOK_ARCH} (artifact arch follows the compiler)")
  endif()
elseif(_skihook_declared_arch)
  # If the probe does not compile (a handful of exotic cross targets), keep the old
  # behaviour and fall back to string matching.
  set(SKIHOOK_ARCH "${_skihook_declared_arch}")
  message(STATUS
    "SKInlineHook: architecture probe unavailable, falling back to "
    "CMAKE_SYSTEM_PROCESSOR '${CMAKE_SYSTEM_PROCESSOR}'")
else()
  message(FATAL_ERROR "SKInlineHook: unsupported processor '${CMAKE_SYSTEM_PROCESSOR}'")
endif()

if(SKIHOOK_ARCH STREQUAL "ARM64")
  set(SKIHOOK_ARCH_DIR arm64)
elseif(SKIHOOK_ARCH STREQUAL "ARM")
  set(SKIHOOK_ARCH_DIR arm)
elseif(SKIHOOK_ARCH STREQUAL "X64")
  set(SKIHOOK_ARCH_DIR x64)
else()
  set(SKIHOOK_ARCH_DIR x86)
endif()
