# Platform detection: only decides SKIHOOK_OS and the platform source directory;
# no decisions beyond compile-time switches are made here.
if(WIN32)
  set(SKIHOOK_OS WINDOWS)
elseif(ANDROID)
  set(SKIHOOK_OS ANDROID)
elseif(CMAKE_SYSTEM_NAME STREQUAL "Linux")
  set(SKIHOOK_OS LINUX)
else()
  message(FATAL_ERROR "SKInlineHook: unsupported operating system '${CMAKE_SYSTEM_NAME}'")
endif()

# Primitive implementation directory: Linux and Android share the POSIX implementation.
if(SKIHOOK_OS STREQUAL "WINDOWS")
  set(SKIHOOK_OS_DIR windows)
elseif(SKIHOOK_OS STREQUAL "LINUX" OR SKIHOOK_OS STREQUAL "ANDROID")
  set(SKIHOOK_OS_DIR posix)
else()
  message(FATAL_ERROR
    "SKInlineHook: platform '${SKIHOOK_OS}' has no primitive implementation. "
    "Supported: WINDOWS / LINUX / ANDROID.")
endif()
