# Linux arm32 (same layout as armeabi-v7a) cross toolchain
# (arm-linux-gnueabihf-gcc + qemu-arm).
#
# Usage: cmake -S . -B build/linux-arm -G Ninja #           -DCMAKE_TOOLCHAIN_FILE=cmake/toolchains/linux-arm.cmake
# A cross build only produces the library and the install tree; there are no
# executable targets. To run something under this root (for example a hand-written
# verification program), use
# qemu-arm-static -L /usr/arm-linux-gnueabihf <executable>.
#
# Only "target system + compiler + root paths" are declared here: the artifacts run
# under qemu-user, so the instruction set stays at the ARMv7-A baseline. Compilation
# defaults to **ARM state** (-marm) - the compiler will not emit Thumb code for the
# library itself, while T32 sites are recognised at run time by the decoder and
# relocator, independently of the host compiler's state.
set(CMAKE_SYSTEM_NAME Linux)
set(CMAKE_SYSTEM_PROCESSOR arm)

set(CMAKE_C_COMPILER arm-linux-gnueabihf-gcc)
set(CMAKE_CXX_COMPILER arm-linux-gnueabihf-g++)

set(CMAKE_FIND_ROOT_PATH /usr/arm-linux-gnueabihf)
set(CMAKE_FIND_ROOT_PATH_MODE_PROGRAM NEVER)
set(CMAKE_FIND_ROOT_PATH_MODE_LIBRARY ONLY)
set(CMAKE_FIND_ROOT_PATH_MODE_INCLUDE ONLY)
set(CMAKE_FIND_ROOT_PATH_MODE_PACKAGE ONLY)

# If executable targets are ever added for the cross build and handed to ctest, ctest
# needs the emulator; -L is passed proactively, otherwise qemu cannot find the target
# libc.
set(CMAKE_CROSSCOMPILING_EMULATOR qemu-arm-static;-L;/usr/arm-linux-gnueabihf)
