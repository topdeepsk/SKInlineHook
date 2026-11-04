// Global trampoline pool: no address-range bucketing, pages are resident and blocks are reused.
#ifndef SKIHOOK_CORE_MEMORY_CODE_POOL_H
#define SKIHOOK_CORE_MEMORY_CODE_POOL_H

#include <cstddef>
#include <cstdint>
#include <vector>

#include "core/memory/maps_parser.h"
#include "core/memory/mem_block.h"
#include "core/memory/page_allocator.h"
#include "internal/status.h"
#include "platform/platform.h"

namespace skihook {

class CodePool {
public:
    static constexpr std::size_t kBlockAlign = 8;

    // Any-address mode: hands "no address constraint" to the backend (reserve_at is passed 0).
    CodePool(const platform::MemoryBackend& backend, std::size_t page_size);

    // When the backend does not support "any address" (Windows' reserve_at demands an exact
    // address), the caller supplies the search window.
    // span is the **window width**: the window is [anchor - span/2, anchor + span - span/2).
    // With a non-empty maps, pages are only looked for in the holes outside the mappings it lists,
    // and probe_attempts means "how many holes may be tried at most"; with an empty maps it probes
    // blindly by grain and probe_attempts means "how many reserve_at calls at most".
    // The contents of maps are copied at construction: the pool outlives the caller's snapshot.
    CodePool(const platform::MemoryBackend& backend, std::size_t page_size, std::uintptr_t anchor, std::size_t span,
             std::size_t probe_attempts, const std::vector<MapsRange>* maps = nullptr);

    // Block reuse: only carves from space that was never allocated; retired blocks are not
    // involved.
    Status Acquire(std::size_t size, MemBlock* out);

    // Retire: goes into quarantine, never back on the free list, and never returned to the OS.
    void Retire(const MemBlock& block);

    Status ReleaseAll();  // The only active reclaim path

    std::size_t PageCount() const { return allocator_.PageCount(); }
    std::size_t RetiredCount() const { return retired_.size(); }
    std::size_t SearchCount() const { return search_count_; }

private:
    struct PageSlot {
        MemBlock mem;
        std::size_t used = 0;
    };

    Status NewPage(MemBlock* out);
    static std::size_t AlignBlock(std::size_t size);
    static bool Carve(PageSlot* slot, std::size_t size, MemBlock* out);

    const platform::MemoryBackend& backend_;
    std::size_t page_size_;
    bool search_region_ = false;
    std::uintptr_t anchor_ = 0;
    std::size_t span_ = 0;
    std::size_t probe_attempts_ = 0;
    std::vector<MapsRange> maps_;
    PageAllocator allocator_;
    std::vector<PageSlot> pages_;
    std::vector<MemBlock> retired_;
    std::size_t search_count_ = 0;
};

}  // namespace skihook

#endif  // SKIHOOK_CORE_MEMORY_CODE_POOL_H
