#include "core/memory/page_allocator.h"

#include <algorithm>

namespace skihook {

PageAllocator::PageAllocator(const platform::MemoryBackend& backend, std::size_t page_size, platform::Prot prot)
    : backend_(backend), page_size_(page_size), prot_(prot) {}

Status PageAllocator::ReserveAt(std::uintptr_t addr, MemBlock* out) {
    if (out == nullptr || page_size_ == 0) {
        return Status::kInvalid;
    }
    *out = MemBlock{};
    void* reserved = nullptr;
    const Status status = backend_.reserve_at(addr, page_size_, prot_, &reserved);
    if (status != Status::kOk) {
        return status;
    }
    // With addr != 0 the backend must claim the requested address; returning anything else means
    // hint semantics, which is treated as a failed claim.
    // addr == 0 means "the backend chooses the address"; then any address it returns is accepted.
    if (reserved == nullptr || (addr != 0 && reinterpret_cast<std::uintptr_t>(reserved) != addr)) {
        if (reserved != nullptr) {
            backend_.release(reserved, page_size_);
        }
        return Status::kNoSpace;
    }
    const std::uintptr_t granted = reinterpret_cast<std::uintptr_t>(reserved);

    MemBlock block;
    block.addr = granted;
    block.size = page_size_;
    block.prot = prot_;
    block.exec = platform::HasProt(prot_, platform::Prot::kExecute);
    block.owned = true;
    pages_.push_back(block);
    *out = block;
    return Status::kOk;
}

void PageAllocator::Adopt(const MemBlock& block) {
    pages_.push_back(block);
}

Status PageAllocator::ReleasePage(std::uintptr_t addr) {
    const auto it =
        std::find_if(pages_.begin(), pages_.end(), [addr](const MemBlock& block) { return block.addr == addr; });
    if (it == pages_.end()) {
        return Status::kOk;  // Not a page this object claimed, so treat it as already released
    }
    const Status status = backend_.release(reinterpret_cast<void*>(addr), page_size_);
    if (status != Status::kOk) {
        return status;  // Keep the record when the release fails, so the caller can retry or
                        // diagnose it
    }
    pages_.erase(it);
    return Status::kOk;
}

Status PageAllocator::ReleaseAll() {
    Status first_failure = Status::kOk;
    // Reverse-order release: the opposite of the allocation order, which makes it easy to line up
    // with the allocation log when diagnosing.
    while (!pages_.empty()) {
        const MemBlock block = pages_.back();
        const Status status = backend_.release(reinterpret_cast<void*>(block.addr), block.size);
        if (status != Status::kOk && first_failure == Status::kOk) {
            first_failure = status;
        }
        pages_.pop_back();
    }
    return first_failure;
}

}  // namespace skihook
