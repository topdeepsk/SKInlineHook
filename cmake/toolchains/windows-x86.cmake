# Windows x86 (32-bit) toolchain: the i686 target shipped with llvm-mingw.
#
# Usage: cmake -S . -B build/windows-x86 -G Ninja #           -DCMAKE_TOOLCHAIN_FILE=cmake/toolchains/windows-x86.cmake
# The artifacts are PE32 libraries; the executables linked against them run directly
# on x64 Windows under WOW64 (no emulator needed).
#
# Only --target is used to switch the triple here; -march / -m32 are deliberately left
# out because they would send clang looking for headers in the host GCC's 32-bit
# runtime, whereas the llvm-mingw i686 sysroot is installed side by side with x86_64.
# --target is the correct way to select the sysroot.
set(CMAKE_SYSTEM_NAME Windows)
set(CMAKE_SYSTEM_PROCESSOR i686)

set(SKIHOOK_X86_TRIPLE i686-w64-windows-gnu)
set(CMAKE_C_COMPILER clang)
set(CMAKE_CXX_COMPILER clang++)
set(CMAKE_C_COMPILER_TARGET ${SKIHOOK_X86_TRIPLE})
set(CMAKE_CXX_COMPILER_TARGET ${SKIHOOK_X86_TRIPLE})

# mingw's i686 default subsystem is WINDOWS (which demands WinMain). Every executable
# target this repository produces is a console program, so -mconsole is applied
# uniformly instead of being repeated per target.
#
# The runtime is also linked statically: llvm-mingw's bin directory only ships an
# x86_64 libc++.dll, so a dynamically linked 32-bit artifact would bind to the 64-bit
# DLL found on PATH and fail at startup with 0xC000007B. After static linking only the
# system-provided api-ms-win-crt-* remain (System32 under WOW64 contains the matching
# 32-bit forwarders), and the process starts directly under WOW64.
set(CMAKE_EXE_LINKER_FLAGS_INIT "-mconsole -static")

# Headers and libraries are looked up only in the target sysroot, executables only on
# the host (the standard three-way split for cross builds).
set(CMAKE_FIND_ROOT_PATH_MODE_PROGRAM NEVER)
set(CMAKE_FIND_ROOT_PATH_MODE_LIBRARY ONLY)
set(CMAKE_FIND_ROOT_PATH_MODE_INCLUDE ONLY)
set(CMAKE_FIND_ROOT_PATH_MODE_PACKAGE ONLY)
