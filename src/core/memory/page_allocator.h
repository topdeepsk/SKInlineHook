// Thin wrapper over page-granular claiming: reserve_at / release / release-all by page, remembering
// which pages it claimed itself.
// It only does "claim a page, give a page back, give everything back"; block splitting and address
// search are out of scope, so CodePool / VeneerArena can reuse it.
#ifndef SKIHOOK_CORE_MEMORY_PAGE_ALLOCATOR_H
#define SKIHOOK_CORE_MEMORY_PAGE_ALLOCATOR_H

#include <cstddef>
#include <cstdint>
#include <vector>

#include "core/memory/mem_block.h"
#include "internal/status.h"
#include "platform/platform.h"

namespace skihook {

class PageAllocator {
public:
    // addr == 0 means "the backend chooses the address".
    // pages are kept in allocation order; ReleaseAll gives them back in reverse order.
    PageAllocator(const platform::MemoryBackend& backend, std::size_t page_size, platform::Prot prot);

    Status ReserveAt(std::uintptr_t addr, MemBlock* out);
    // Takes over a page that was already reserved elsewhere (NearAllocator), so that it belongs to
    // this object's ReleaseAll.
    void Adopt(const MemBlock& block);
    Status ReleasePage(std::uintptr_t addr);
    Status ReleaseAll();  // Idempotent: returns kOk directly when no page is claimed

    std::size_t PageCount() const { return pages_.size(); }
    const std::vector<MemBlock>& Pages() const { return pages_; }
    std::size_t PageSize() const { return page_size_; }
    platform::Prot Prot() const { return prot_; }

private:
    const platform::MemoryBackend& backend_;
    std::size_t page_size_;
    platform::Prot prot_;
    std::vector<MemBlock> pages_;
};

}  // namespace skihook

#endif  // SKIHOOK_CORE_MEMORY_PAGE_ALLOCATOR_H
