// Policy layer for writing code pages: backup, protection derivation, cross-page splitting,
// rollback. P1 implementation.
#ifndef SKIHOOK_CORE_MEMORY_CODE_PATCHER_H
#define SKIHOOK_CORE_MEMORY_CODE_PATCHER_H

#include <cstddef>
#include <cstdint>
#include <vector>

#include "core/memory/protection_registry.h"
#include "internal/status.h"
#include "platform/platform.h"

namespace skihook {

// Number of bytes covered by one aligned atomic write.
constexpr std::size_t kAtomicWriteBytes = 8;

class CodePatcher {
public:
    // backup may be nullptr; when non-null the original bytes at dst are written into it.
    Status Write(void* dst, const void* src, std::size_t size, std::uint8_t* backup);
    Status Read(void* src, void* dst, std::size_t size);

    // Lays down the whole patch with **a single aligned 8-byte store**.
    // Precondition: dst is 8-byte aligned and the whole window stays inside one page; otherwise
    // kInvalid is returned and the caller degrades to Write.
    // backup may be nullptr; when non-null the original 8 bytes at dst are written into it, and
    // uninstall writes the very same value back.
    Status WriteAtomic8(void* dst, std::uint64_t value, std::uint8_t* backup);

    // Clears the protection derivation records. Only called once the pages have been given back
    // (unhook_all(RELEASE_MEMORY)).
    void ClearRegistry();

    // Production path: process-wide default backend + process-wide registry.
    static CodePatcher& Shared();

    // Injectable path: the backend and the registry are owned by the caller and must outlive this
    // object.
    // The library itself only uses Shared() below; this constructor exists to run the same write
    // semantics on top of another backend.
    CodePatcher(const platform::MemoryBackend& backend, ProtectionRegistry& registry);

private:
    struct PageState {
        std::uintptr_t page = 0;
        bool added_read = false;
        bool added_write = false;
    };

    const platform::MemoryBackend& backend_;
    ProtectionRegistry& registry_;
};

}  // namespace skihook

#endif  // SKIHOOK_CORE_MEMORY_CODE_PATCHER_H
