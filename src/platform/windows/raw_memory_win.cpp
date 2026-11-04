// Windows primitive implementation: every access to own memory goes through the kernel
// interface and never raises a signal.
#include <windows.h>

#include <cstddef>
#include <cstdint>

#include "platform/platform.h"

namespace skihook::platform {
namespace {

std::size_t PageSize() {
    static const std::size_t value = []() {
        SYSTEM_INFO info{};
        GetSystemInfo(&info);
        return static_cast<std::size_t>(info.dwPageSize);
    }();
    return value;
}

std::size_t Grain() {
    static const std::size_t value = []() {
        SYSTEM_INFO info{};
        GetSystemInfo(&info);
        return static_cast<std::size_t>(info.dwAllocationGranularity);
    }();
    return value;
}

// Windows has no "write-only" page, so kWrite can only map to PAGE_READWRITE.
DWORD ToNativeProtect(Prot prot) {
    const bool readable = HasProt(prot, Prot::kRead);
    const bool writable = HasProt(prot, Prot::kWrite);
    const bool executable = HasProt(prot, Prot::kExecute);
    if (executable) {
        if (writable) {
            return PAGE_EXECUTE_READWRITE;
        }
        return readable ? PAGE_EXECUTE_READ : PAGE_EXECUTE;
    }
    if (writable) {
        return PAGE_READWRITE;
    }
    return readable ? PAGE_READONLY : PAGE_NOACCESS;
}

// Only ERROR_NOACCESS (998) and ERROR_PARTIAL_COPY (299) mean "inaccessible"; everything
// else is never guessed.
// 299: for a page-aligned whole-page request it can only mean "this range is not fully
// mapped", so it is treated as unreadable, and the following protect(R|X) probe separates
// "unmapped" (487) from "insufficient permissions".
// 487: the page is not mapped at all, so kInvalid is reported directly.
Status MapMemoryError(DWORD error) {
    switch (error) {
        case ERROR_NOACCESS:
        case ERROR_PARTIAL_COPY:
            return Status::kDenied;
        case ERROR_INVALID_ADDRESS:
            return Status::kInvalid;
        default:
            return Status::kUnknown;
    }
}

Status VmRead(std::uintptr_t addr, void* buf, std::size_t size) {
    SIZE_T done = 0;
    if (ReadProcessMemory(GetCurrentProcess(), reinterpret_cast<LPCVOID>(addr), buf, static_cast<SIZE_T>(size),
                          &done) == FALSE) {
        return MapMemoryError(GetLastError());
    }
    // Short reads are not stitched together: the backup must be one complete snapshot.
    return done == static_cast<SIZE_T>(size) ? Status::kOk : Status::kUnknown;
}

Status VmWrite(std::uintptr_t addr, const void* buf, std::size_t size) {
    SIZE_T done = 0;
    if (WriteProcessMemory(GetCurrentProcess(), reinterpret_cast<LPVOID>(addr), buf, static_cast<SIZE_T>(size),
                           &done) == FALSE) {
        return MapMemoryError(GetLastError());
    }
    return done == static_cast<SIZE_T>(size) ? Status::kOk : Status::kUnknown;
}

// Precondition: addr/size are page-aligned, guaranteed by the caller.
Status Protect(void* addr, std::size_t size, Prot prot) {
    DWORD previous = 0;
    if (VirtualProtect(addr, static_cast<SIZE_T>(size), ToNativeProtect(prot), &previous) != FALSE) {
        return Status::kOk;
    }
    return MapMemoryError(GetLastError());
}

Status ReserveAt(std::uintptr_t addr, std::size_t size, Prot initial, void** out) {
    if (out == nullptr) {
        return Status::kUnknown;
    }
    *out = nullptr;
    // addr == 0 means "no fixed address", so the backend picks one itself (same as mmap(NULL)).
    const bool any_address = addr == 0;
    void* block = VirtualAlloc(any_address ? nullptr : reinterpret_cast<void*>(addr), static_cast<SIZE_T>(size),
                               MEM_RESERVE | MEM_COMMIT, ToNativeProtect(initial));
    if (block == nullptr) {
        return Status::kNoSpace;
    }
    // The hint is only a suggestion: if the returned address is not the requested one, free
    // it and report a reservation failure.
    if (!any_address && reinterpret_cast<std::uintptr_t>(block) != addr) {
        VirtualFree(block, 0, MEM_RELEASE);
        return Status::kNoSpace;
    }
    *out = block;
    return Status::kOk;
}

Status Release(void* addr, std::size_t size) {
    (void)size;  // MEM_RELEASE must free the whole block, so size can only be 0.
    return VirtualFree(addr, 0, MEM_RELEASE) != FALSE ? Status::kOk : Status::kUnknown;
}

void FlushICache(void* addr, std::size_t size) {
    FlushInstructionCache(GetCurrentProcess(), addr, static_cast<SIZE_T>(size));
}

const MemoryBackend kWindowsBackend = {
    &PageSize,
    &Grain,
    &VmRead,
    &VmWrite,
    &Protect,
    &ReserveAt,
    &Release,
    &FlushICache,
    // Windows has no /proc/self/maps, so this capability is not provided. The pool window
    // therefore stays a 16MB blind probe.
    nullptr,
};

}  // namespace

const MemoryBackend& DefaultBackend() {
    return kWindowsBackend;
}

}  // namespace skihook::platform
