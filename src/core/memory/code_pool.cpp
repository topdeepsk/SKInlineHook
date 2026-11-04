#include "core/memory/code_pool.h"

#include "core/memory/near_allocator.h"

namespace skihook {

namespace {

constexpr platform::Prot kPoolProt = platform::Prot::kReadWriteExecute;

}  // namespace

CodePool::CodePool(const platform::MemoryBackend& backend, std::size_t page_size)
    : backend_(backend), page_size_(page_size), allocator_(backend, page_size, kPoolProt) {}

CodePool::CodePool(const platform::MemoryBackend& backend, std::size_t page_size, std::uintptr_t anchor,
                   std::size_t span, std::size_t probe_attempts, const std::vector<MapsRange>* maps)
    : backend_(backend),
      page_size_(page_size),
      search_region_(true),
      anchor_(anchor),
      span_(span),
      probe_attempts_(probe_attempts),
      maps_(maps != nullptr ? *maps : std::vector<MapsRange>()),
      allocator_(backend, page_size, kPoolProt) {}

std::size_t CodePool::AlignBlock(std::size_t size) {
    return (size + kBlockAlign - 1) / kBlockAlign * kBlockAlign;
}

bool CodePool::Carve(PageSlot* slot, std::size_t size, MemBlock* out) {
    if (slot->used + size > slot->mem.size) {
        return false;
    }
    MemBlock block;
    block.addr = slot->mem.addr + slot->used;
    block.size = size;
    block.prot = slot->mem.prot;
    block.exec = slot->mem.exec;
    block.jit = slot->mem.jit;
    block.is_near = false;  // The trampoline has no distance constraint
    block.owned = true;
    slot->used += size;
    *out = block;
    return true;
}

Status CodePool::NewPage(MemBlock* out) {
    ++search_count_;
    if (!search_region_) {
        return allocator_.ReserveAt(0, out);  // No address constraint: let the backend decide
    }
    // maps is the **snapshot taken when the pool was first created**, so the pages the pool claimed
    // afterwards are not in it. Without adding them back, the next page creation would hit the pages
    // it had already claimed at the first candidate of the same hole, and from then on it could
    // never create a second page -- instrumentation (bridge + trampoline) is the first thing to
    // expose this. Adding the existing pages as "mapped" splits the hole naturally into the pieces
    // outside the existing pages; the price is one copy of the mapping table per page creation
    // (which happens only rarely).
    std::vector<MapsRange> effective;
    const std::vector<MapsRange>* maps = nullptr;
    if (!maps_.empty()) {
        effective = maps_;
        for (const PageSlot& slot : pages_) {
            effective.push_back({slot.mem.addr, slot.mem.addr + slot.mem.size, slot.mem.prot});
        }
        maps = &effective;
    }
    NearAllocator near(backend_, span_, probe_attempts_, maps);
    MemBlock page;
    const Status status = near.Reserve(anchor_, page_size_, &page);
    if (status != Status::kOk) {
        return status;
    }
    page.is_near = false;
    allocator_.Adopt(page);  // Once adopted, PageAllocator handles the release uniformly
    *out = page;
    return Status::kOk;
}

Status CodePool::Acquire(std::size_t size, MemBlock* out) {
    if (out == nullptr || size == 0 || page_size_ == 0) {
        return Status::kInvalid;
    }
    *out = MemBlock{};

    const std::size_t need = AlignBlock(size);
    if (need > page_size_) {
        return Status::kNoSpace;  // A block may not span pages
    }

    for (PageSlot& slot : pages_) {
        if (Carve(&slot, need, out)) {
            return Status::kOk;
        }
    }

    MemBlock page;
    const Status status = NewPage(&page);
    if (status != Status::kOk) {
        return status;
    }
    PageSlot slot;
    slot.mem = page;
    pages_.push_back(slot);
    if (!Carve(&pages_.back(), need, out)) {
        return Status::kNoSpace;
    }
    return Status::kOk;
}

void CodePool::Retire(const MemBlock& block) {
    if (!block.valid()) {
        return;
    }
    retired_.push_back(block);  // quarantine: for diagnostics and accounting only, never back on
                                // the free list
}

Status CodePool::ReleaseAll() {
    const Status status = allocator_.ReleaseAll();
    pages_.clear();
    retired_.clear();
    search_count_ = 0;
    return status;
}

}  // namespace skihook
