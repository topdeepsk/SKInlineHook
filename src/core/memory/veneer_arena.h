// Near-address veneer pool: bucketed by range, pages are resident, blocks are reused, and retired
// blocks are never reclaimed.
#ifndef SKIHOOK_CORE_MEMORY_VENEER_ARENA_H
#define SKIHOOK_CORE_MEMORY_VENEER_ARENA_H

#include <cstddef>
#include <cstdint>
#include <map>
#include <vector>

#include "core/memory/maps_parser.h"
#include "core/memory/mem_block.h"
#include "core/memory/page_allocator.h"
#include "internal/status.h"
#include "platform/platform.h"

namespace skihook {

class VeneerArena {
public:
    // bucket_span is both the "bucket width" and the "address search window width" (arm64 uses
    // 128MB, for example).
    // An empty maps means that search probes blindly.
    VeneerArena(const platform::MemoryBackend& backend, std::size_t bucket_span,
                const std::vector<MapsRange>* maps = nullptr);

    // With fresh == true all free blocks and the bucket's existing pages are skipped and a new page
    // is created directly.
    // The new page is still registered in the bucket, so its remaining space is visible to later
    // non-fresh requests.
    Status Acquire(std::uintptr_t anchor, std::size_t size, bool fresh, std::size_t probe_attempts, MemBlock* out);

    // Retire: accounting only, never back onto the free list. Pages are resident and only
    // ReleaseAll gives them back.
    void Retire(const MemBlock& block);

    Status ReleaseAll();

    std::size_t SearchCount() const { return search_count_; }  // Number of address searches
                                                               // triggered (= new pages created)
    std::size_t PageCount() const { return allocator_.PageCount(); }
    std::size_t RetiredCount() const { return retired_.size(); }
    std::size_t BucketCount() const { return buckets_.size(); }

    static constexpr std::size_t kBlockAlign = 8;

private:
    struct PageSlot {
        MemBlock mem;
        std::size_t used = 0;
    };

    struct Bucket {
        std::vector<PageSlot> pages;
    };

    static std::size_t AlignBlock(std::size_t size);
    static bool Carve(PageSlot* slot, std::size_t size, MemBlock* out);

    const platform::MemoryBackend& backend_;
    std::size_t bucket_span_;
    const std::vector<MapsRange>* maps_;
    std::size_t page_size_;
    PageAllocator allocator_;
    std::map<std::uintptr_t, Bucket> buckets_;
    std::vector<MemBlock> retired_;
    std::size_t search_count_ = 0;
};

}  // namespace skihook

#endif  // SKIHOOK_CORE_MEMORY_VENEER_ARENA_H
