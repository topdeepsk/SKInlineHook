// Platform primitive interface: it only describes "read/write a block of memory, change
// permissions, reserve a block of addresses", and contains no OS headers.
#ifndef SKIHOOK_PLATFORM_PLATFORM_H
#define SKIHOOK_PLATFORM_PLATFORM_H

#include <cstddef>
#include <cstdint>
#include <string>

#include "internal/status.h"

namespace skihook::platform {

enum class Prot : std::uint8_t {
    kNone = 0,
    kRead = 1,
    kWrite = 2,
    kExecute = 4,
    kReadWrite = kRead | kWrite,
    kReadExecute = kRead | kExecute,
    kReadWriteExecute = kRead | kWrite | kExecute,
};

constexpr Prot operator|(Prot a, Prot b) {
    return Prot(static_cast<std::uint8_t>(static_cast<std::uint8_t>(a) | static_cast<std::uint8_t>(b)));
}

constexpr bool HasProt(Prot value, Prot bit) {
    return (static_cast<std::uint8_t>(value) & static_cast<std::uint8_t>(bit)) != 0;
}

using Status = skihook::Status;

struct MemoryBackend {
    std::size_t (*page_size)();
    std::size_t (*grain)();  // allocation granularity: 64KB on Win, usually = page_size on POSIX

    // Read own memory via the kernel interface: unreadable returns kDenied, no signal raised.
    Status (*vm_read)(std::uintptr_t addr, void* buf, std::size_t size);

    // Write own memory via the kernel interface: unwritable returns kDenied.
    Status (*vm_write)(std::uintptr_t addr, const void* buf, std::size_t size);

    // addr/size must be page-aligned; may only move within this VMA's VM_MAY* range.
    Status (*protect)(void* addr, std::size_t size, Prot prot);

    // Occupy the given address: failure returns kNoSpace, never overwrites an existing
    // mapping. addr == 0 means "no fixed address", and the backend picks one itself
    // (equivalent to mmap(NULL) / VirtualAlloc(NULL)).
    Status (*reserve_at)(std::uintptr_t addr, std::size_t size, Prot initial, void** out);
    Status (*release)(void* addr, std::size_t size);

    void (*flush_icache)(void* addr, std::size_t size);  // may be a no-op

    // Read the **raw text** of this process's address-space mappings (POSIX /proc/self/maps):
    // the platform layer does only I/O, parsing is left to core's maps_parser. Platforms
    // without this capability use nullptr; if provided but unavailable this time (no procfs /
    // denied by the sandbox / empty content) it returns something other than kOk. Both kinds
    // of "cannot obtain" mean the same thing to the caller: treat it as having no maps.
    Status (*read_self_maps)(std::string* text);
};

// Provided by the platform directory selected by CMake (per-platform impls from P4 on).
const MemoryBackend& DefaultBackend();

}  // namespace skihook::platform

#endif  // SKIHOOK_PLATFORM_PLATFORM_H
