// Common description of an allocation result: one block of our own writable/executable memory.
#ifndef SKIHOOK_CORE_MEMORY_MEM_BLOCK_H
#define SKIHOOK_CORE_MEMORY_MEM_BLOCK_H

#include <cstddef>
#include <cstdint>

#include "platform/platform.h"

namespace skihook {

struct MemBlock {
    std::uintptr_t addr = 0;
    std::size_t size = 0;
    platform::Prot prot = platform::Prot::kNone;
    bool exec = false;     // The containing page is executable
    bool jit = false;      // Came from a JIT-specific mapping
    bool is_near = false;  // Distance constrained allocation (veneer); the name avoids the
                           // `near` empty macro from windows.h
    bool owned = false;    // Reserved by this library, so only this library gives it back

    bool valid() const { return addr != 0 && size != 0; }
};

}  // namespace skihook

#endif  // SKIHOOK_CORE_MEMORY_MEM_BLOCK_H
