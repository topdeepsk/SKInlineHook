#include "core/memory/veneer_arena.h"

#include "core/memory/near_allocator.h"

namespace skihook {

VeneerArena::VeneerArena(const platform::MemoryBackend& backend, std::size_t bucket_span,
                         const std::vector<MapsRange>* maps)
    : backend_(backend),
      bucket_span_(bucket_span),
      maps_(maps),
      page_size_(backend.page_size != nullptr ? backend.page_size() : 0),
      allocator_(backend, backend.page_size != nullptr ? backend.page_size() : 0, platform::Prot::kReadWriteExecute) {}

std::size_t VeneerArena::AlignBlock(std::size_t size) {
    return (size + kBlockAlign - 1) / kBlockAlign * kBlockAlign;
}

bool VeneerArena::Carve(PageSlot* slot, std::size_t size, MemBlock* out) {
    if (slot->used + size > slot->mem.size) {
        return false;
    }
    MemBlock block;
    block.addr = slot->mem.addr + slot->used;
    block.size = size;
    block.prot = slot->mem.prot;
    block.exec = slot->mem.exec;
    block.jit = slot->mem.jit;
    block.is_near = true;
    block.owned = true;
    slot->used += size;
    *out = block;
    return true;
}

Status VeneerArena::Acquire(std::uintptr_t anchor, std::size_t size, bool fresh, std::size_t probe_attempts,
                            MemBlock* out) {
    if (out == nullptr || size == 0 || bucket_span_ == 0 || page_size_ == 0) {
        return Status::kInvalid;
    }
    *out = MemBlock{};

    const std::size_t need = AlignBlock(size);
    if (need > page_size_) {
        return Status::kNoSpace;  // A block may not span pages
    }

    const std::uintptr_t bucket_key = anchor - anchor % bucket_span_;
    const auto inserted = buckets_.insert({bucket_key, Bucket{}});
    Bucket& bucket = inserted.first->second;

    // 1. Free blocks in the bucket's existing pages: no maps read, no probing. Skipped entirely
    //    when fresh.
    if (!fresh) {
        for (PageSlot& slot : bucket.pages) {
            if (Carve(&slot, need, out)) {
                return Status::kOk;
            }
        }
    }

    // 2. Create a new page: run the address search with the bucket centre as the anchor.
    NearAllocator near(backend_, bucket_span_, probe_attempts, maps_);
    MemBlock page;
    ++search_count_;
    const Status status = near.Reserve(bucket_key + bucket_span_ / 2, page_size_, &page);
    if (status != Status::kOk) {
        if (inserted.second && bucket.pages.empty()) {
            buckets_.erase(inserted.first);
        }
        return status;
    }

    // 3. Register the new page in the bucket (regardless of fresh), so its remaining space is
    //    visible to later non-fresh requests.
    allocator_.Adopt(page);
    PageSlot slot;
    slot.mem = page;
    bucket.pages.push_back(slot);
    if (!Carve(&bucket.pages.back(), need, out)) {
        return Status::kNoSpace;
    }
    return Status::kOk;
}

void VeneerArena::Retire(const MemBlock& block) {
    if (!block.valid()) {
        return;
    }
    retired_.push_back(block);  // quarantine: for diagnostics and accounting only, never back on
                                // the free list
}

Status VeneerArena::ReleaseAll() {
    const Status status = allocator_.ReleaseAll();  // The only active reclaim path
    buckets_.clear();
    retired_.clear();
    search_count_ = 0;
    return status;
}

}  // namespace skihook
