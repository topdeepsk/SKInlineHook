#include "core/memory/code_patcher.h"

#include <algorithm>
#include <cstring>

#include "core/memory/prot_derive.h"

namespace skihook {
namespace {

// Page buffer limit: C++ has no VLA, so buffers are always std::vector, which also keeps an
// absurd page size out.
constexpr std::size_t kMaxPageSize = 64 * 1024;

bool IsPowerOfTwo(std::size_t value) {
    return value != 0 && (value & (value - 1)) == 0;
}

std::uintptr_t AlignDown(std::uintptr_t addr, std::size_t align) {
    return addr & ~(static_cast<std::uintptr_t>(align) - 1);
}

std::uintptr_t AlignUp(std::uintptr_t addr, std::size_t align) {
    return AlignDown(addr + static_cast<std::uintptr_t>(align) - 1, align);
}

}  // namespace

CodePatcher::CodePatcher(const platform::MemoryBackend& backend, ProtectionRegistry& registry)
    : backend_(backend), registry_(registry) {}

CodePatcher& CodePatcher::Shared() {
    static ProtectionRegistry registry;
    static CodePatcher instance(platform::DefaultBackend(), registry);
    return instance;
}

Status CodePatcher::Write(void* dst, const void* src, std::size_t size, std::uint8_t* backup) {
    if (size == 0) {
        return Status::kOk;
    }
    if (dst == nullptr || src == nullptr) {
        return Status::kUnknown;
    }
    const std::size_t page_size = backend_.page_size();
    if (!IsPowerOfTwo(page_size) || page_size > kMaxPageSize) {
        return Status::kUnsupported;
    }

    const auto dst_addr = reinterpret_cast<std::uintptr_t>(dst);
    const auto dst_end = dst_addr + static_cast<std::uintptr_t>(size);
    const std::uintptr_t first_page = AlignDown(dst_addr, page_size);
    const std::size_t page_count = static_cast<std::size_t>((AlignUp(dst_end, page_size) - first_page) / page_size);

    std::vector<PageState> states(page_count);
    std::vector<std::uint8_t> scratch(page_size);

    // Only drop the bits this object added; already processed pages are restored in reverse order.
    const auto restore = [&](std::size_t done) {
        for (std::size_t i = done; i-- > 0;) {
            const PageState& state = states[i];
            if (!state.added_read && !state.added_write) {
                continue;
            }
            backend_.protect(reinterpret_cast<void*>(state.page), page_size,
                             ComposeOriginal(!state.added_read, !state.added_write));
        }
    };

    for (std::size_t i = 0; i < page_count; ++i) {
        const std::uintptr_t page = first_page + i * page_size;
        PageState& state = states[i];
        state.page = page;

        // The fragment to write on this page: the first and last pages may only cover part of it.
        const std::uintptr_t chunk = std::max(page, dst_addr);
        const std::uintptr_t chunk_end = std::min(page + page_size, dst_end);
        const auto len = static_cast<std::size_t>(chunk_end - chunk);
        const auto page_offset = static_cast<std::size_t>(chunk - page);
        const auto src_offset = static_cast<std::size_t>(chunk - dst_addr);
        const auto* patch = static_cast<const std::uint8_t*>(src) + src_offset;
        const std::uint8_t* original = scratch.data() + page_offset;

        // (1) Read: if the whole page reads successfully it was readable; on failure only kDenied
        // qualifies for the R|X window.
        ProtObservation observation;
        observation.read = backend_.vm_read(page, scratch.data(), page_size);
        if (observation.read != Status::kOk) {
            if (observation.read != Status::kDenied) {
                restore(i);  // ENOSYS / EPERM and the like are not permission problems: no guessing
                return Status::kUnknown;
            }
            observation.read_fallback =
                backend_.protect(reinterpret_cast<void*>(page), page_size, platform::Prot::kReadExecute);
            if (observation.read_fallback != Status::kOk) {
                restore(i);
                return MapProtectFailure(observation.read_fallback);
            }
            state.added_read = true;
            if (backend_.vm_read(page, scratch.data(), page_size) != Status::kOk) {
                restore(i + 1);
                return Status::kUnknown;
            }
        }

        // (2) Backup: take only the fragment of dst..dst+size that falls on this page.
        if (backup != nullptr) {
            std::memcpy(backup + src_offset, original, len);
        }

        // (3) Write: try a direct write first (RWX/JIT pages never call protect at all), and only
        // retry with W added when it is denied.
        // After the first write failure we cannot tell "not a single byte was written" from "the
        // first half was written", so any later failure must roll back.
        bool need_rollback = false;
        const auto rollback = [&]() {
            if (need_rollback) {
                backend_.vm_write(chunk, original, len);
                need_rollback = false;
            }
        };

        observation.write = backend_.vm_write(chunk, patch, len);
        if (observation.write != Status::kOk) {
            need_rollback = true;
            if (observation.write != Status::kDenied) {
                rollback();
                restore(i + 1);
                return Status::kUnknown;
            }
            observation.write_fallback =
                backend_.protect(reinterpret_cast<void*>(page), page_size, platform::Prot::kReadWriteExecute);
            if (observation.write_fallback != Status::kOk) {
                rollback();
                restore(i + 1);
                return MapProtectFailure(observation.write_fallback);
            }
            state.added_write = true;
            if (backend_.vm_write(chunk, patch, len) != Status::kOk) {
                rollback();
                restore(i + 1);
                return Status::kUnknown;
            }
            need_rollback = false;
        }

        const ProtDerivation derivation = DeriveProtection(observation);
        if (derivation.status != Status::kOk) {
            // The observed combination does not match the executed path (should not happen): treat
            // it as undecidable and never leave half-changed protections behind.
            rollback();
            restore(i + 1);
            return derivation.status;
        }
        registry_.Remember(page, derivation.original);
    }

    // Flush the icache first and restore the protection afterwards: on XOM (--xp) pages cache
    // maintenance has to read the range through its VA, so flushing after restoring "not readable"
    // would SIGSEGV straight away.
    backend_.flush_icache(dst, size);
    restore(page_count);
    return Status::kOk;
}

void CodePatcher::ClearRegistry() {
    registry_.Clear();
}

// kAtomicOnce: the whole patch is squeezed into a single aligned 8-byte store.
//
// There is exactly one difference from Write: the step that actually changes the target contents
// must be a single instruction, so vm_write cannot be used (it may be split into several copies and
// other threads would then see a half-new, half-old state). Here vm_write only serves as the
// "writability probe", and the data it writes **is the original value** -- even if it is split, the
// memory contents do not change, so it is a content-neutral probe.
//
// The second difference: whether a user-mode store lands depends on the page protection, and the
// recorded Windows probe is optimistic (WriteProcessMemory succeeds on a privately writable VAD plus
// exec page), so "probe succeeded" is not evidence that a store can be done directly -- this function
// always switches the page to R|W|X itself before storing. The price: if the derived original
// protection gains a spurious W because of that optimism, the page stays writable after the restore
// (this only happens for private r-x pages on Windows; the probe on image code pages is honest).
Status CodePatcher::WriteAtomic8(void* dst, std::uint64_t value, std::uint8_t* backup) {
    if (dst == nullptr) {
        return Status::kUnknown;
    }
    const std::size_t page_size = backend_.page_size();
    if (!IsPowerOfTwo(page_size) || page_size > kMaxPageSize) {
        return Status::kUnsupported;
    }

    const auto addr = reinterpret_cast<std::uintptr_t>(dst);
    if (addr % kAtomicWriteBytes != 0) {
        return Status::kInvalid;  // Unaligned means a single instruction cannot be guaranteed: the
                                  // caller degrades
    }
    if (addr % page_size > page_size - kAtomicWriteBytes) {
        return Status::kInvalid;  // An 8-byte store that crosses a page is no longer atomic
    }
    const std::uintptr_t page = AlignDown(addr, page_size);
    const auto offset = static_cast<std::size_t>(addr - page);

    std::vector<std::uint8_t> scratch(page_size);
    PageState state;
    state.page = page;

    // Rollback on failure: only drop the bits this function added, never leave half-changed
    // protections (the same rule as Write step (4)).
    const auto restore = [&](platform::Prot original) {
        if (state.added_read || state.added_write) {
            backend_.protect(reinterpret_cast<void*>(page), page_size, original);
        }
    };

    // (1) Read probe: if the whole page reads successfully it was readable; on failure only kDenied
    // qualifies for the R|X window.
    ProtObservation observation;
    observation.read = backend_.vm_read(page, scratch.data(), page_size);
    if (observation.read != Status::kOk) {
        if (observation.read != Status::kDenied) {
            return Status::kUnknown;  // ENOSYS / EPERM and the like are not permission problems: no
                                      // guessing
        }
        observation.read_fallback =
            backend_.protect(reinterpret_cast<void*>(page), page_size, platform::Prot::kReadExecute);
        if (observation.read_fallback != Status::kOk) {
            return MapProtectFailure(observation.read_fallback);
        }
        state.added_read = true;
        if (backend_.vm_read(page, scratch.data(), page_size) != Status::kOk) {
            restore(platform::Prot::kExecute);  // The read window only added R
            return Status::kUnknown;
        }
    }

    // (2) Back up the 8 bytes: uninstall writes the same value back; neither N nor the backup is
    // recomputed.
    const std::uint8_t* original = scratch.data() + offset;
    if (backup != nullptr) {
        std::memcpy(backup, original, kAtomicWriteBytes);
    }

    // (3) Trial write (contents = original value, so this probe changes no byte): retry with W added
    // only on failure.
    observation.write = backend_.vm_write(addr, original, kAtomicWriteBytes);
    if (observation.write != Status::kOk) {
        if (observation.write != Status::kDenied) {
            restore(platform::Prot::kExecute);
            return Status::kUnknown;
        }
        observation.write_fallback =
            backend_.protect(reinterpret_cast<void*>(page), page_size, platform::Prot::kReadWriteExecute);
        if (observation.write_fallback != Status::kOk) {
            restore(platform::Prot::kExecute);
            return MapProtectFailure(observation.write_fallback);
        }
        state.added_write = true;
        if (backend_.vm_write(addr, original, kAtomicWriteBytes) != Status::kOk) {
            restore(ComposeOriginal(!state.added_read, false));
            return Status::kUnknown;
        }
    }

    // (4) Protection derivation must finish before touching the contents: if it fails, not a single
    // byte of the target has changed.
    const ProtDerivation derivation = DeriveProtection(observation);
    if (derivation.status != Status::kOk) {
        restore(ComposeOriginal(!state.added_read, false));
        return derivation.status;
    }

    // (5) Before the store **this function** must switch the page to writable: a successful probe
    // does not mean a user-mode store will land.
    if (!state.added_write) {
        const Status granted =
            backend_.protect(reinterpret_cast<void*>(page), page_size, platform::Prot::kReadWriteExecute);
        if (granted != Status::kOk) {
            restore(platform::Prot::kExecute);
            return MapProtectFailure(granted);
        }
        state.added_write = true;
    }

    // (6) The only change to the target contents: one aligned 8-byte store.
    //    volatile keeps it from being optimised away; both the x86-64 and the AArch64 qword store are
    //    single instructions, and when 8-byte aligned they do not cross a cache line either, so other
    //    threads only ever see the old 8 bytes or the new 8 bytes.
    *reinterpret_cast<volatile std::uint64_t*>(dst) = value;

    // (7) Restore: in atomic-write mode the write window was necessarily opened by this function, so
    // it is given back at the derived original protection.
    // Same reasoning as Write: flushing the icache must happen before the protection is restored,
    // otherwise an XOM page crashes.
    backend_.flush_icache(dst, kAtomicWriteBytes);
    restore(derivation.original);
    registry_.Remember(page, derivation.original);
    return Status::kOk;
}

Status CodePatcher::Read(void* src, void* dst, std::size_t size) {
    if (size == 0) {
        return Status::kOk;
    }
    if (src == nullptr || dst == nullptr) {
        return Status::kUnknown;
    }
    const std::size_t page_size = backend_.page_size();
    if (!IsPowerOfTwo(page_size) || page_size > kMaxPageSize) {
        return Status::kUnsupported;
    }

    const auto src_addr = reinterpret_cast<std::uintptr_t>(src);
    const auto src_end = src_addr + static_cast<std::uintptr_t>(size);
    const std::uintptr_t first_page = AlignDown(src_addr, page_size);
    const std::size_t page_count = static_cast<std::size_t>((AlignUp(src_end, page_size) - first_page) / page_size);

    std::vector<PageState> states(page_count);

    // The read window is always R|X; only R was added, so restore to X.
    const auto restore = [&](std::size_t done) {
        for (std::size_t i = done; i-- > 0;) {
            if (states[i].added_read) {
                backend_.protect(reinterpret_cast<void*>(states[i].page), page_size, platform::Prot::kExecute);
            }
        }
    };

    auto* out = static_cast<std::uint8_t*>(dst);
    for (std::size_t i = 0; i < page_count; ++i) {
        const std::uintptr_t page = first_page + i * page_size;
        states[i].page = page;

        const std::uintptr_t chunk = std::max(page, src_addr);
        const std::uintptr_t chunk_end = std::min(page + page_size, src_end);
        const auto len = static_cast<std::size_t>(chunk_end - chunk);
        const auto dst_offset = static_cast<std::size_t>(chunk - src_addr);

        const Status read = backend_.vm_read(chunk, out + dst_offset, len);
        if (read == Status::kOk) {
            continue;
        }
        if (read != Status::kDenied) {
            restore(i);
            return Status::kUnknown;
        }
        const Status fallback =
            backend_.protect(reinterpret_cast<void*>(page), page_size, platform::Prot::kReadExecute);
        if (fallback != Status::kOk) {
            restore(i);
            return MapProtectFailure(fallback);
        }
        states[i].added_read = true;
        if (backend_.vm_read(chunk, out + dst_offset, len) != Status::kOk) {
            restore(i + 1);
            return Status::kUnknown;
        }
    }

    restore(page_count);
    return Status::kOk;
}

}  // namespace skihook
