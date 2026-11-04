# Target-pair validation and default rule generation.
# The supported matrix is exactly the branches in skihook_validate_target; the default
# rules are computed into a header at configure time, per (OS, ARCH).

function(skihook_validate_target)
  set(_supported FALSE)
  if(SKIHOOK_OS STREQUAL "WINDOWS" AND (SKIHOOK_ARCH STREQUAL "X86" OR SKIHOOK_ARCH STREQUAL "X64"))
    set(_supported TRUE)
  elseif(SKIHOOK_OS STREQUAL "LINUX")
    set(_supported TRUE)
  elseif(SKIHOOK_OS STREQUAL "ANDROID")
    set(_supported TRUE)
  endif()

  if(NOT _supported)
    message(FATAL_ERROR
      "SKInlineHook: unsupported target pair ${SKIHOOK_OS} + ${SKIHOOK_ARCH}. "
      "See cmake/platform.cmake for the supported (OS, ARCH) pairs.")
  endif()

  message(STATUS "SKInlineHook: target pair ${SKIHOOK_OS} + ${SKIHOOK_ARCH}")
endfunction()

function(skihook_generate_rules_header)
  # ---- The architecture decides the set of forms ----
  if(SKIHOOK_ARCH STREQUAL "ARM64")
    set(_patch_forms "(SKIHOOK_JUMP_BRANCH_IMM)")
    set(_veneer_forms "(SKIHOOK_JUMP_LDR_LITERAL)")
    set(_reloc_forms "(SKIHOOK_JUMP_BRANCH_IMM | SKIHOOK_JUMP_LDR_LITERAL)")
    set(_veneer_distance 134217728)   # +/-128MB
    set(_literal_align 4)
    set(_safe_footprint 4)
  elseif(SKIHOOK_ARCH STREQUAL "ARM")
    set(_patch_forms "(SKIHOOK_JUMP_BRANCH_IMM)")
    set(_veneer_forms "(SKIHOOK_JUMP_LDR_LITERAL)")
    set(_reloc_forms "(SKIHOOK_JUMP_BRANCH_IMM | SKIHOOK_JUMP_LDR_LITERAL)")
    set(_veneer_distance 33554432)    # +/-32MB
    set(_literal_align 4)
    set(_safe_footprint 4)
  elseif(SKIHOOK_ARCH STREQUAL "X64")
    set(_patch_forms "(SKIHOOK_JUMP_REL32)")
    set(_veneer_forms "(SKIHOOK_JUMP_ABS_PTR)")
    set(_reloc_forms "(SKIHOOK_JUMP_REL32 | SKIHOOK_JUMP_ABS_PTR)")
    set(_veneer_distance 2147483648)  # +/-2GB
    set(_literal_align 0)
    set(_safe_footprint 5)
  else()
    set(_patch_forms "(SKIHOOK_JUMP_REL32 | SKIHOOK_JUMP_ABS_PTR)")
    set(_veneer_forms "(SKIHOOK_JUMP_ABS_PTR)")
    set(_reloc_forms "(SKIHOOK_JUMP_REL32 | SKIHOOK_JUMP_ABS_PTR)")
    set(_veneer_distance 2147483648)
    set(_literal_align 0)
    set(_safe_footprint 5)
  endif()

  # ---- The platform decides the capability switches ----
  # "Refuse when it cannot be determined" is deliberately not listed here: that is
  # unconditional behaviour, not a configurable capability.
  set(_features "SKIHOOK_FEAT_VENEER")
  if(SKIHOOK_OS STREQUAL "LINUX" OR SKIHOOK_OS STREQUAL "ANDROID")
    set(_features "${_features} | SKIHOOK_FEAT_PROC_MAPS")
  endif()

  set(SKIHOOK_RULES_PATCH_FORMS "${_patch_forms}")
  set(SKIHOOK_RULES_VENEER_FORMS "${_veneer_forms}")
  set(SKIHOOK_RULES_RELOC_FORMS "${_reloc_forms}")
  set(SKIHOOK_RULES_VENEER_DISTANCE "${_veneer_distance}")
  set(SKIHOOK_RULES_LITERAL_ALIGN "${_literal_align}")
  set(SKIHOOK_RULES_SAFE_FOOTPRINT "${_safe_footprint}")
  set(SKIHOOK_RULES_FEATURES "(${_features})")

  configure_file(
    "${PROJECT_SOURCE_DIR}/cmake/rules_defaults.h.in"
    "${CMAKE_BINARY_DIR}/generated/skihook/rules_defaults.h"
    @ONLY)

  message(STATUS "SKInlineHook: generating rules_defaults.h (veneer_distance=${_veneer_distance} literal_align=${_literal_align})")
endfunction()
