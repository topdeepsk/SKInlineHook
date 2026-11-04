include(CMakePackageConfigHelpers)

# Install layout: libraries and static archives to lib/, executables to bin/,
# public headers to include/skihook/, CMake package config to lib/cmake/SKInlineHook/.
install(TARGETS skihook
  EXPORT SKInlineHookTargets
  ARCHIVE DESTINATION lib
  LIBRARY DESTINATION lib
  RUNTIME DESTINATION bin
  INCLUDES DESTINATION include)

install(DIRECTORY "${PROJECT_SOURCE_DIR}/include/skihook"
  DESTINATION include
  FILES_MATCHING PATTERN "*.h")

# The generated rules header is installed with the library: the public header
# jump_forms.h depends on its target macros.
install(FILES "${CMAKE_BINARY_DIR}/generated/skihook/rules_defaults.h"
  DESTINATION include/skihook)

# The generated config header: the public header instrument.h depends on its
# capability macros.
install(FILES "${CMAKE_BINARY_DIR}/generated/skihook/config.h"
  DESTINATION include/skihook)

install(EXPORT SKInlineHookTargets
  FILE SKInlineHookTargets.cmake
  NAMESPACE skihook::
  DESTINATION lib/cmake/SKInlineHook)

write_basic_package_version_file(
  "${CMAKE_BINARY_DIR}/SKInlineHookConfigVersion.cmake"
  VERSION "${PROJECT_VERSION}"
  COMPATIBILITY SameMajorVersion)

configure_package_config_file(
  "${PROJECT_SOURCE_DIR}/cmake/SKInlineHookConfig.cmake.in"
  "${CMAKE_BINARY_DIR}/SKInlineHookConfig.cmake"
  INSTALL_DESTINATION lib/cmake/SKInlineHook)

install(FILES
  "${CMAKE_BINARY_DIR}/SKInlineHookConfig.cmake"
  "${CMAKE_BINARY_DIR}/SKInlineHookConfigVersion.cmake"
  DESTINATION lib/cmake/SKInlineHook)
