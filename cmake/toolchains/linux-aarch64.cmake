# Linux aarch64 cross toolchain (aarch64-linux-gnu-gcc + qemu-user).
#
# Usage: cmake -S . -B build/linux-aarch64 -G Ninja #           -DCMAKE_TOOLCHAIN_FILE=cmake/toolchains/linux-aarch64.cmake
# A cross build only produces the library and the install tree; there are no
# executable targets. To run something under this root (for example a hand-written
# verification program), use
# qemu-aarch64-static -L /usr/aarch64-linux-gnu <executable>.
#
# Only "target system + compiler + root paths" are declared, with no extra flags such
# as -march: the cross artifacts run under qemu-user and the instruction set must stay
# at the ARMv8-A baseline for the 4.2 emulator to accept them.
set(CMAKE_SYSTEM_NAME Linux)
set(CMAKE_SYSTEM_PROCESSOR aarch64)

set(CMAKE_C_COMPILER aarch64-linux-gnu-gcc)
set(CMAKE_CXX_COMPILER aarch64-linux-gnu-g++)

# Headers and libraries are looked up only in the target root, executables only on the
# host (the standard three-way split for cross builds).
set(CMAKE_FIND_ROOT_PATH /usr/aarch64-linux-gnu)
set(CMAKE_FIND_ROOT_PATH_MODE_PROGRAM NEVER)
set(CMAKE_FIND_ROOT_PATH_MODE_LIBRARY ONLY)
set(CMAKE_FIND_ROOT_PATH_MODE_INCLUDE ONLY)
set(CMAKE_FIND_ROOT_PATH_MODE_PACKAGE ONLY)

# If executable targets are ever added for the cross build and handed to ctest, ctest
# needs the emulator; -L is passed proactively, otherwise qemu cannot find the target
# libc.
set(CMAKE_CROSSCOMPILING_EMULATOR qemu-aarch64-static;-L;/usr/aarch64-linux-gnu)
